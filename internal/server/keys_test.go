package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/rvault/internal/store"
)

func testKeyLine(t *testing.T, comment string) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

func TestKeysPage(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()

	rec := do(t, h, "GET", "/admin/keys", "", cookie...)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "No API keys yet") {
		t.Fatalf("empty list: %d", rec.Code)
	}

	line, fp := testKeyLine(t, "<script>alert(1)</script>")
	add := func(name, key, perm string) *http.Response {
		return postForm(t, h, "/admin/keys", url.Values{
			"name": {name}, "public_key": {key}, "permission": {perm},
		}, cookie...).Result()
	}
	if res := add("ci <b>runner</b>", line, "read"); res.StatusCode != http.StatusSeeOther ||
		res.Header.Get("Location") != "/admin/keys?ok=key-added" {
		t.Fatalf("add: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	k, err := st.KeyByFingerprint(ctx, fp)
	if err != nil || k.Name != "ci <b>runner</b>" || k.Permission != store.PermRead {
		t.Fatalf("stored key: %v %+v", err, k)
	}

	rec = do(t, h, "GET", "/admin/keys?ok=key-added", "", cookie...)
	body := rec.Body.String()
	// html/template encodes the '+' of base64 fingerprints as &#43;.
	if !strings.Contains(body, strings.ReplaceAll(fp, "+", "&#43;")) || !strings.Contains(body, "API key added") || !strings.Contains(body, "active") {
		t.Fatalf("list after add: %s", body)
	}
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, "<b>runner</b>") {
		t.Fatal("key name or comment is not HTML-escaped")
	}

	// Invalid input re-displays the form with the error and the input.
	for name, c := range map[string]struct{ name, key, perm, want string }{
		"duplicate key":  {"other", line, "read", "already registered"},
		"duplicate name": {"ci <b>runner</b>", mustLine(t), "read", "already exists"},
		"bad key":        {"x", "ssh-rsa AAAA", "read", "not a valid OpenSSH public key"},
		"bad permission": {"x", mustLine(t), "admin", "unknown permission"},
	} {
		rec := postForm(t, h, "/admin/keys", url.Values{"name": {c.name}, "public_key": {c.key}, "permission": {c.perm}}, cookie...)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), `value="x"`) && c.name == "x" {
			t.Fatalf("%s: form input not preserved", name)
		}
	}

	// Revoke.
	target := "/admin/keys/" + strconv.FormatInt(k.ID, 10) + "/revoke"
	rec = postForm(t, h, target, nil, cookie...)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/keys?ok=key-revoked" {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if _, err := st.KeyByFingerprint(ctx, fp); err == nil {
		t.Fatal("key still active after revoke")
	}
	rec = do(t, h, "GET", "/admin/keys", "", cookie...)
	if !strings.Contains(rec.Body.String(), "revoked") || strings.Contains(rec.Body.String(), target) {
		t.Fatalf("list after revoke: %s", rec.Body)
	}
	for _, bad := range []string{"/admin/keys/999/revoke", "/admin/keys/abc/revoke", "/admin/keys/-1/revoke"} {
		if rec := postForm(t, h, bad, nil, cookie...); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", bad, rec.Code)
		}
	}
}

func TestKeysExpiry(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	add := func(name, key, expires string) *httptest.ResponseRecorder {
		return postForm(t, h, "/admin/keys", url.Values{
			"name": {name}, "public_key": {key}, "permission": {"read"}, "expires_at": {expires},
		}, cookie...)
	}

	line, fp := testKeyLine(t, "")
	expires := time.Now().Add(48 * time.Hour).Truncate(time.Minute)
	field := expires.Format("2006-01-02T15:04") // as sent by a datetime-local input
	if rec := add("temp", line, field); rec.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	k, err := st.KeyByFingerprint(ctx, fp)
	if err != nil || !k.ExpiresAt.Equal(expires) {
		t.Fatalf("stored key: %v %+v, want expiry %v", err, k, expires)
	}
	body := do(t, h, "GET", "/admin/keys", "", cookie...).Body.String()
	if !strings.Contains(body, expires.Format("2006-01-02 15:04")) {
		t.Fatalf("expiry not listed: %s", body)
	}

	// Without expiry, the key never expires.
	line2, fp2 := testKeyLine(t, "")
	if rec := add("forever", line2, ""); rec.Code != http.StatusSeeOther {
		t.Fatalf("add without expiry: %d %s", rec.Code, rec.Body)
	}
	if k, err := st.KeyByFingerprint(ctx, fp2); err != nil || !k.ExpiresAt.IsZero() {
		t.Fatalf("key without expiry: %v %+v", err, k)
	}

	for name, c := range map[string]struct{ value, want string }{
		"past":    {time.Now().Add(-time.Hour).Format("2006-01-02T15:04"), "must be in the future"},
		"garbage": {"tomorrow", "must be a date and time"},
	} {
		rec := add("x", mustLine(t), c.value)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) ||
			!strings.Contains(rec.Body.String(), `value="`+c.value+`"`) {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestKeysSetExpiry(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	line, fp := testKeyLine(t, "")
	k, err := st.KeyAdd(ctx, "ci", line, store.PermRead, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	target := "/admin/keys/" + strconv.FormatInt(k.ID, 10) + "/expiry"
	set := func(target, value string) *httptest.ResponseRecorder {
		return postForm(t, h, target, url.Values{"expires_at": {value}}, cookie...)
	}

	// The list offers the form for active keys.
	if body := do(t, h, "GET", "/admin/keys", "", cookie...).Body.String(); !strings.Contains(body, `action="`+target+`"`) {
		t.Fatalf("no expiry form: %s", body)
	}

	expires := time.Now().Add(72 * time.Hour).Truncate(time.Minute)
	field := expires.Format("2006-01-02T15:04")
	if rec := set(target, field); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/keys?ok=key-expiry" {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got, err := st.KeyByFingerprint(ctx, fp); err != nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("stored expiry: %v %+v", err, got)
	}
	// The form is pre-filled with the current expiry.
	body := do(t, h, "GET", "/admin/keys?ok=key-expiry", "", cookie...).Body.String()
	if !strings.Contains(body, `value="`+field+`"`) || !strings.Contains(body, "API key expiry updated") {
		t.Fatalf("list after set: %s", body)
	}

	for name, c := range map[string]struct{ value, want string }{
		"past":    {time.Now().Add(-time.Hour).Format("2006-01-02T15:04"), "must be in the future"},
		"garbage": {"soon", "must be a date and time"},
	} {
		if rec := set(target, c.value); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ci: ") ||
			!strings.Contains(rec.Body.String(), c.want) {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if got, _ := st.KeyByFingerprint(ctx, fp); !got.ExpiresAt.Equal(expires) {
		t.Fatalf("expiry changed by an invalid value: %+v", got)
	}

	// An empty value removes the expiry.
	if rec := set(target, ""); rec.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if got, err := st.KeyByFingerprint(ctx, fp); err != nil || !got.ExpiresAt.IsZero() {
		t.Fatalf("after remove: %v %+v", err, got)
	}

	// Revoked and unknown keys.
	if err := st.KeyRevoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{target, "/admin/keys/999/expiry", "/admin/keys/abc/expiry"} {
		if rec := set(bad, field); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", bad, rec.Code)
		}
	}
	if body := do(t, h, "GET", "/admin/keys", "", cookie...).Body.String(); strings.Contains(body, `action="`+target+`"`) {
		t.Fatal("expiry form shown for a revoked key")
	}

	// A session is required.
	if rec := postForm(t, h, "/admin/keys/1/expiry", url.Values{"expires_at": {""}}); rec.Code != http.StatusSeeOther ||
		rec.Header().Get("Location") != "/admin/login" {
		t.Fatalf("without session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestKeysRequireSession(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	line, fp := testKeyLine(t, "")
	wantRedirect(t, do(t, h.admin, "GET", "/admin/keys", ""), "/admin/login")
	wantRedirect(t, postForm(t, h.admin, "/admin/keys",
		url.Values{"name": {"evil"}, "public_key": {line}, "permission": {"read-write"}}), "/admin/login")
	if _, err := st.KeyByFingerprint(context.Background(), fp); err == nil {
		t.Fatal("key added without a session")
	}

	// A bootstrap session must set a password first.
	rec := postForm(t, h.admin, "/admin/login", url.Values{"login": {"admin"}, "password": {testPassphrase}})
	cookie := cookieOf(t, rec)
	wantRedirect(t, postForm(t, h.admin, "/admin/keys",
		url.Values{"name": {"evil"}, "public_key": {line}, "permission": {"read-write"}}, cookie...), "/admin/account")
	if _, err := st.KeyByFingerprint(context.Background(), fp); err == nil {
		t.Fatal("key added with a bootstrap session")
	}
}

func TestKeysCrossOrigin(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	line, fp := testKeyLine(t, "")
	rec := postForm(t, h, "/admin/keys", url.Values{"name": {"evil"}, "public_key": {line}, "permission": {"read-write"}},
		append([]string{"Sec-Fetch-Site", "cross-site"}, cookie...)...)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site add: %d", rec.Code)
	}
	if _, err := st.KeyByFingerprint(context.Background(), fp); err == nil {
		t.Fatal("key added by a cross-site request")
	}
}

func mustLine(t *testing.T) string {
	t.Helper()
	line, _ := testKeyLine(t, "")
	return line
}

func TestKeysTemplateCorruptedRow(t *testing.T) {
	var buf strings.Builder
	err := templates.ExecuteTemplate(&buf, "keys.html", pageData{
		User:        "admin",
		Permissions: store.Permissions,
		Keys:        []store.APIKey{{ID: 7, Name: "tampered", Fingerprint: "SHA256:x", Corrupted: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "integrity check failed") || !strings.Contains(buf.String(), "/admin/keys/7/revoke") {
		t.Fatalf("corrupted row: %s", buf.String())
	}
}
