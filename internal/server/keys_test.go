package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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
	spec := keyList(time.Now())
	keys, view := spec.build([]store.APIKey{{ID: 7, Name: "tampered", Fingerprint: "SHA256:x", Corrupted: true}},
		spec.parse(nil))
	err := templates.ExecuteTemplate(&buf, "keys.html", pageData{
		User:     "admin",
		Keys:     keys,
		ListView: view,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "integrity check failed") || !strings.Contains(buf.String(), "/admin/keys/7/revoke") {
		t.Fatalf("corrupted row: %s", buf.String())
	}
}

func keyNames(list []store.APIKey) []string {
	out := make([]string, len(list))
	for i, k := range list {
		out[i] = k.Name
	}
	return out
}

func TestKeyListSortAndSearch(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	list := []store.APIKey{
		{ID: 1, Name: "deploy", Permission: store.PermReadWrite, Fingerprint: "SHA256:aaa", Comment: "ci@runner",
			CreatedAt: now.Add(-3 * time.Hour), LastUsedAt: now.Add(-time.Minute)},
		{ID: 2, Name: "Backup", Permission: store.PermRead, Fingerprint: "SHA256:bbb",
			CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}, // expired
		{ID: 3, Name: "old", Permission: store.PermRead, Fingerprint: "SHA256:ccc",
			CreatedAt: now.Add(-4 * time.Hour), RevokedAt: now.Add(-30 * time.Minute)},
		{ID: 4, Name: "monitor", Permission: store.PermRead, Fingerprint: "SHA256:ddd",
			CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour)},
		{ID: 5, Name: "tampered", Fingerprint: "SHA256:eee", Corrupted: true, CreatedAt: now.Add(-5 * time.Hour)},
	}
	spec := keyList(now)
	for _, tt := range []struct {
		query string
		want  []string
	}{
		// Default: active, expired, corrupted, revoked; then by name.
		{"", []string{"deploy", "monitor", "Backup", "tampered", "old"}},
		{"sort=status&dir=desc", []string{"old", "tampered", "Backup", "deploy", "monitor"}},
		{"sort=name", []string{"Backup", "deploy", "monitor", "old", "tampered"}},
		{"sort=added", []string{"monitor", "Backup", "deploy", "old", "tampered"}},
		{"sort=used", []string{"deploy", "Backup", "monitor", "old", "tampered"}},
		// Soonest expiry first, keys that never expire last.
		{"sort=expires", []string{"Backup", "monitor", "deploy", "old", "tampered"}},
		{"sort=permission", []string{"tampered", "Backup", "monitor", "old", "deploy"}}, // a corrupted key has none
		{"q=expired", []string{"Backup"}},
		{"q=revoked", []string{"old"}},
		{"q=integrity", []string{"tampered"}},
		{"q=CI%40runner", []string{"deploy"}},
		{"q=sha256:ddd", []string{"monitor"}},
		{"q=read-write", []string{"deploy"}},
	} {
		v, err := url.ParseQuery(tt.query)
		if err != nil {
			t.Fatal(err)
		}
		if got := keyNames(spec.filterAndSort(list, spec.parse(v))); !slices.Equal(got, tt.want) {
			t.Errorf("%q: got %v, want %v", tt.query, got, tt.want)
		}
	}
}

func TestKeysNewPage(t *testing.T) {
	h, _, cookie := newAdminHandler(t)
	body := do(t, h, "GET", "/admin/keys", "", cookie...).Body.String()
	if !strings.Contains(body, `<a class="btn primary" href="/admin/keys/new">`) || strings.Contains(body, `name="public_key"`) {
		t.Error("list: no New button, or the add form is still on it")
	}
	if !strings.Contains(body, "No API keys yet") {
		t.Error("list: no empty state")
	}
	rec := do(t, h, "GET", "/admin/keys/new", "", cookie...)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/admin/keys"`) {
		t.Fatalf("new page: %d", rec.Code)
	}
	// A validation error re-displays the form with the input.
	rec = postForm(t, h, "/admin/keys", url.Values{"name": {"my-key"}, "public_key": {"not a key"}, "permission": {"read"}}, cookie...)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `value="my-key"`) ||
		!strings.Contains(rec.Body.String(), "New API key") {
		t.Fatalf("invalid key: %d", rec.Code)
	}
}

func TestKeysActionsKeepTheView(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	var ids []int64
	for i := range listPageSize + 2 {
		line, _ := testKeyLine(t, "")
		k, err := st.KeyAdd(ctx, fmt.Sprintf("k%03d", i), line, store.PermRead, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, k.ID)
	}
	view := "/admin/keys?dir=desc&page=2&sort=name"
	body := do(t, h, "GET", view, "", cookie...).Body.String()
	if !strings.Contains(body, ">k001<") || strings.Contains(body, ">k051<") || !strings.Contains(body, "51–52 of 52 keys") {
		t.Fatal("second page of keys sorted by name descending: wrong rows")
	}
	if !strings.Contains(body, `<input type="hidden" name="page" value="2">`) {
		t.Fatal("row actions do not keep the view")
	}

	state := url.Values{"sort": {"name"}, "dir": {"desc"}, "page": {"2"}}
	target := "/admin/keys/" + strconv.FormatInt(ids[0], 10)
	rec := postForm(t, h, target+"/revoke", state, cookie...)
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || loc != "/admin/keys?dir=desc&ok=key-revoked&page=2&sort=name" {
		t.Fatalf("revoke: %d, back to %q", rec.Code, loc)
	}
	state.Set("expires_at", "")
	rec = postForm(t, h, "/admin/keys/"+strconv.FormatInt(ids[1], 10)+"/expiry", state, cookie...)
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || loc != "/admin/keys?dir=desc&ok=key-expiry&page=2&sort=name" {
		t.Fatalf("expiry: %d, back to %q", rec.Code, loc)
	}
	// Only list parameters are kept: no open redirect.
	rec = postForm(t, h, "/admin/keys/"+strconv.FormatInt(ids[2], 10)+"/revoke",
		url.Values{"page": {"//evil.example"}, "sort": {"https://evil.example"}}, cookie...)
	if loc := rec.Header().Get("Location"); loc != "/admin/keys?ok=key-revoked" {
		t.Fatalf("crafted state: back to %q", loc)
	}
}
