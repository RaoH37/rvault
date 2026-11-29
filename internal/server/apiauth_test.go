package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/rvault/internal/apisig"
	"github.com/RaoH37/rvault/internal/sshkey"
	"github.com/RaoH37/rvault/internal/store"
)

// signWith builds an Authorization header with full control over its parts.
func signWith(t *testing.T, signer ssh.Signer, keyID, namespace, method, uri, host string, body []byte, ts time.Time) string {
	t.Helper()
	nonce, err := apisig.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	p := apisig.Params{KeyID: keyID, Timestamp: ts.Unix(), Nonce: nonce}
	msg := apisig.Canonical(method, uri, host, p, apisig.Digest(body))
	if p.Signature, err = sshkey.Sign(signer, namespace, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	return apisig.Format(p)
}

// sign signs a request for the given signer at time ts.
func sign(t *testing.T, signer ssh.Signer, method, uri, host, body string, ts time.Time) string {
	t.Helper()
	return signWith(t, signer, ssh.FingerprintSHA256(signer.PublicKey()), apisig.Namespace, method, uri, host, []byte(body), ts)
}

// send sends a request with an explicit Authorization header (none if empty).
func send(t *testing.T, h http.Handler, method, target, body, auth string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	if auth != "" {
		headers = append(headers, "Authorization", auth)
	}
	return do(t, h, method, target, body, headers...)
}

func TestAPIRequiresSignature(t *testing.T) {
	h, _ := newTestHandlers(t, Options{})
	for _, target := range []string{"/credentials", "/credentials/1", "/by-name/x/raw", "/nope"} {
		rec := do(t, h.api, "GET", target, "")
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Signature" ||
			!strings.Contains(rec.Body.String(), `"unauthorized"`) {
			t.Fatalf("%s: %d %v %s", target, rec.Code, rec.Header(), rec.Body)
		}
	}
	// A Bearer token (e.g. a fingerprint) is not enough.
	rec := do(t, h.api, "GET", "/credentials", "", "Authorization", "Bearer SHA256:abc")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bearer: %d", rec.Code)
	}
}

func TestAPIReadOnlyKey(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	ctx := context.Background()
	if err := st.Create(ctx, &store.Credential{Name: "db", Content: "secret"}); err != nil {
		t.Fatal(err)
	}
	reader := registerKey(t, st, store.PermRead)
	now := h.clock.now()

	rec := send(t, h.api, "GET", "/credentials/1/raw", "", sign(t, reader, "GET", "/credentials/1/raw", "localhost", "", now))
	if rec.Code != http.StatusOK || rec.Body.String() != "secret" {
		t.Fatalf("read: %d %s", rec.Code, rec.Body)
	}
	body := `{"name":"x","credentials":"y"}`
	for _, c := range []struct{ method, target, body string }{
		{"POST", "/credentials", body},
		{"PUT", "/credentials/1", body},
		{"DELETE", "/credentials/1", ""},
	} {
		rec := send(t, h.api, c.method, c.target, c.body, sign(t, reader, c.method, c.target, "localhost", c.body, now))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with a read-only key: %d", c.method, c.target, rec.Code)
		}
	}
	if c, err := st.Get(ctx, 1); err != nil || c.Content != "secret" {
		t.Fatalf("credential changed by a read-only key: %v %+v", err, c)
	}
}

func TestAPISignatureTampering(t *testing.T) {
	h, st := newTestHandlers(t, Options{AllowedHosts: []string{"vault.example"}})
	ctx := context.Background()
	for _, name := range []string{"one", "two"} {
		if err := st.Create(ctx, &store.Credential{Name: name, Content: "secret-" + name}); err != nil {
			t.Fatal(err)
		}
	}
	key := registerKey(t, st, store.PermReadWrite)
	keyID := ssh.FingerprintSHA256(key.PublicKey())
	now := h.clock.now()
	put := `{"name":"one","credentials":"new"}`

	tests := []struct {
		name                 string
		method, target, body string
		auth                 string
		headers              []string
	}{
		{"body changed", "PUT", "/credentials/1", `{"name":"one","credentials":"evil"}`,
			sign(t, key, "PUT", "/credentials/1", "localhost", put, now), nil},
		{"path changed", "GET", "/credentials/2/raw", "",
			sign(t, key, "GET", "/credentials/1/raw", "localhost", "", now), nil},
		{"query added", "GET", "/credentials?x=1", "",
			sign(t, key, "GET", "/credentials", "localhost", "", now), nil},
		{"method changed", "DELETE", "/credentials/1", "",
			sign(t, key, "GET", "/credentials/1", "localhost", "", now), nil},
		{"host changed", "GET", "/credentials", "",
			sign(t, key, "GET", "/credentials", "vault.example", "", now), nil},
		{"too old", "GET", "/credentials", "",
			sign(t, key, "GET", "/credentials", "localhost", "", now.Add(-apisig.MaxSkew-time.Second)), nil},
		{"too far in the future", "GET", "/credentials", "",
			sign(t, key, "GET", "/credentials", "localhost", "", now.Add(apisig.MaxSkew+time.Second)), nil},
		{"signed before server start", "GET", "/credentials", "",
			sign(t, key, "GET", "/credentials", "localhost", "", now.Add(-time.Second)), nil},
		{"wrong namespace", "GET", "/credentials", "",
			signWith(t, key, keyID, "git", "GET", "/credentials", "localhost", nil, now), nil},
		{"signed by an unregistered key claiming a registered keyid", "GET", "/credentials", "",
			signWith(t, newSSHSigner(t), keyID, apisig.Namespace, "GET", "/credentials", "localhost", nil, now), nil},
		{"unregistered key", "GET", "/credentials", "",
			sign(t, newSSHSigner(t), "GET", "/credentials", "localhost", "", now), nil},
		{"Content-Digest mismatch", "PUT", "/credentials/1", put,
			sign(t, key, "PUT", "/credentials/1", "localhost", put, now), []string{"Content-Digest", apisig.Digest([]byte("other"))}},
		{"malformed header", "GET", "/credentials", "", `Signature keyid="` + keyID + `"`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := send(t, h.api, tt.method, tt.target, tt.body, tt.auth, tt.headers...)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401: %s", rec.Code, rec.Body)
			}
		})
	}
	for _, name := range []string{"one", "two"} {
		if c, err := st.GetByName(ctx, name); err != nil || c.Content != "secret-"+name {
			t.Fatalf("%s modified: %v %+v", name, err, c)
		}
	}

	// Controls: the same requests, untampered, are accepted.
	for _, c := range []struct {
		name, method, target, body string
		headers                    []string
	}{
		{"valid GET", "GET", "/credentials/2/raw", "", nil},
		{"valid PUT with Content-Digest", "PUT", "/credentials/1", put, []string{"Content-Digest", apisig.Digest([]byte(put))}},
	} {
		rec := send(t, h.api, c.method, c.target, c.body, sign(t, key, c.method, c.target, "localhost", c.body, now), c.headers...)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	// The port is not signed: proxies commonly rewrite it.
	req := httptest.NewRequest("GET", "http://localhost:9999/credentials", nil)
	req.Header.Set("Authorization", sign(t, key, "GET", "/credentials", "localhost:12345", "", now))
	rec := httptest.NewRecorder()
	h.api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("different port: %d", rec.Code)
	}
}

func TestAPIReplay(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	key := registerKey(t, st, store.PermReadWrite)
	auth := sign(t, key, "GET", "/credentials", "localhost", "", h.clock.now())
	if rec := send(t, h.api, "GET", "/credentials", "", auth); rec.Code != http.StatusOK {
		t.Fatalf("first: %d", rec.Code)
	}
	for _, d := range []time.Duration{0, 30 * time.Second, apisig.MaxSkew} {
		h.clock.advance(d)
		if rec := send(t, h.api, "GET", "/credentials", "", auth); rec.Code != http.StatusUnauthorized {
			t.Fatalf("replay after %v: %d", d, rec.Code)
		}
	}
	// Within the window, a new nonce is accepted.
	if rec := send(t, h.api, "GET", "/credentials", "", sign(t, key, "GET", "/credentials", "localhost", "", h.clock.now())); rec.Code != http.StatusOK {
		t.Fatalf("new nonce: %d", rec.Code)
	}
}

func TestAPIRevokedKey(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	ctx := context.Background()
	key := registerKey(t, st, store.PermReadWrite)
	k, err := st.KeyByFingerprint(ctx, ssh.FingerprintSHA256(key.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if rec := send(t, h.api, "GET", "/credentials", "", sign(t, key, "GET", "/credentials", "localhost", "", h.clock.now())); rec.Code != http.StatusOK {
		t.Fatalf("before revoke: %d", rec.Code)
	}
	if err := st.KeyRevoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if rec := send(t, h.api, "GET", "/credentials", "", sign(t, key, "GET", "/credentials", "localhost", "", h.clock.now())); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after revoke: %d", rec.Code)
	}
}

func TestAPIRecordsKeyUsage(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	ctx := context.Background()
	key := registerKey(t, st, store.PermRead)
	lastUsed := func() time.Time {
		k, err := st.KeyByFingerprint(ctx, ssh.FingerprintSHA256(key.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		return k.LastUsedAt
	}
	get := func() {
		rec := send(t, h.api, "GET", "/credentials", "", sign(t, key, "GET", "/credentials", "localhost", "", h.clock.now()))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET: %d", rec.Code)
		}
	}
	start := h.clock.now()
	get()
	if !lastUsed().Equal(start) {
		t.Fatalf("last used = %v, want %v", lastUsed(), start)
	}
	// Throttled: a second use within keyTouchInterval is not written.
	h.clock.advance(10 * time.Second)
	get()
	if !lastUsed().Equal(start) {
		t.Fatalf("last used updated too often: %v", lastUsed())
	}
	h.clock.advance(keyTouchInterval)
	get()
	if want := h.clock.now(); !lastUsed().Equal(want) {
		t.Fatalf("last used = %v, want %v", lastUsed(), want)
	}
}

func TestAPIBodyTooLarge(t *testing.T) {
	h, _ := newTestHandlers(t, Options{})
	body := `{"name":"a","credentials":"` + strings.Repeat("a", maxBodySize) + `"}`
	rec := do(t, h.signed(), "POST", "/credentials", body)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", rec.Code)
	}
	var e errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error == "" {
		t.Fatalf("error body: %s", rec.Body)
	}
}

func TestNonceCache(t *testing.T) {
	c := &nonceCache{m: make(map[string]int64)}
	if ok, full := c.add("a", 100, 50); !ok || full {
		t.Fatal("first add refused")
	}
	if ok, _ := c.add("a", 100, 60); ok {
		t.Fatal("replay accepted")
	}
	// Expired entries are purged when the cache is full.
	for i := range maxNonces - 1 {
		c.m[strconv.Itoa(i)] = 10
	}
	if ok, full := c.add("b", 200, 150); !ok || full {
		t.Fatalf("add with expired entries: ok=%v full=%v", ok, full)
	}
	// Only "b" is left: "a" (expiry 100) has expired too.
	if _, ok := c.m["b"]; !ok || len(c.m) != 1 {
		t.Fatalf("expired entries not purged: %d left", len(c.m))
	}
	// Live entries are never evicted: the cache reports full instead.
	for i := range maxNonces {
		c.m[strconv.Itoa(i)] = 1000
	}
	if ok, full := c.add("c", 1000, 150); ok || !full {
		t.Fatalf("full cache: ok=%v full=%v", ok, full)
	}
}

func TestAPIRefusesExpiredKey(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	signer := newSSHSigner(t)
	line := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	// KeyAdd wants an expiry in the future of the real clock, and requests
	// must not predate the server start (the fake clock).
	start := h.clock.now()
	if now := time.Now(); now.After(start) {
		start = now
	}
	expires := start.Add(time.Hour).Truncate(time.Second)
	if _, err := st.KeyAdd(context.Background(), "temp", line, store.PermRead, expires); err != nil {
		t.Fatal(err)
	}
	get := func() int {
		now := h.clock.now()
		return send(t, h.api, "GET", "/credentials", "", sign(t, signer, "GET", "/credentials", "localhost", "", now)).Code
	}

	h.clock.advance(expires.Add(-time.Second).Sub(h.clock.now()))
	if code := get(); code != http.StatusOK {
		t.Fatalf("before expiry: %d", code)
	}
	h.clock.advance(time.Second)
	if code := get(); code != http.StatusUnauthorized {
		t.Fatalf("at expiry: %d", code)
	}

	// Extending the expiry makes the key usable again.
	k, err := st.KeyByFingerprint(context.Background(), ssh.FingerprintSHA256(signer.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.KeySetExpiry(context.Background(), k.ID, h.clock.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("after extending the expiry: %d", code)
	}
}
