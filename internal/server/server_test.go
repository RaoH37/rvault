package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/credentials/internal/apisig"
	"github.com/RaoH37/credentials/internal/store"
	"github.com/RaoH37/credentials/internal/vault"
)

type handlers struct {
	api, admin http.Handler
	clock      *fakeClock
	st         *store.Store
	t          *testing.T
}

// signed returns the API handler wrapped so that every request without an
// Authorization header is signed by a read-write test key, registered on
// first use.
func (h handlers) signed() http.Handler {
	h.t.Helper()
	signer := registerKey(h.t, h.st, store.PermReadWrite)
	return autoSign{next: h.api, signer: signer, clock: h.clock}
}

type autoSign struct {
	next   http.Handler
	signer ssh.Signer
	clock  *fakeClock
}

func (a autoSign) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		body, _ := io.ReadAll(r.Body)
		auth, err := apisig.SignRequest(a.signer, r.Method, r.URL.RequestURI(), r.Host, body, a.clock.now())
		if err != nil {
			panic(err)
		}
		r.Header.Set("Authorization", auth)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	a.next.ServeHTTP(w, r)
}

// registerKey creates an Ed25519 key, registers it with perm and returns
// its signer.
func registerKey(t *testing.T, st *store.Store, perm store.Permission) ssh.Signer {
	t.Helper()
	signer := newSSHSigner(t)
	line := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if _, err := st.KeyAdd(context.Background(), "test-"+ssh.FingerprintSHA256(signer.PublicKey())[7:15], line, perm); err != nil {
		t.Fatal(err)
	}
	return signer
}

func newSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// fakeClock is a manually advanced clock for session and throttling tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const (
	testPassphrase    = "test passphrase"
	testAdminPassword = "test admin password"
)

func newTestHandlers(t *testing.T, opts Options) (handlers, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"),
		[]byte(testPassphrase),
		store.WithKDFParams(vault.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	admin := newAdmin(st, logger, opts, clock.now)
	api := newAPI(st, logger, opts, clock.now)
	return handlers{
		api:   api.middleware(api.authenticate(api.apiRoutes())),
		admin: admin.middleware(admin.adminRoutes()),
		clock: clock,
		st:    st,
		t:     t,
	}, st
}

// signIn sets the admin password, signs in and returns the Cookie header
// pair to pass to do.
func signIn(t *testing.T, h http.Handler, st *store.Store) []string {
	t.Helper()
	if err := st.AdminSet(context.Background(), "admin", []byte(testAdminPassword)); err != nil {
		t.Fatal(err)
	}
	return login(t, h, "admin", testAdminPassword)
}

// login posts the login form and returns the Cookie header pair.
func login(t *testing.T, h http.Handler, user, password string) []string {
	t.Helper()
	rec := postForm(t, h, "/admin/login", url.Values{"login": {user}, "password": {password}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login %q: %d %s", user, rec.Code, rec.Body)
	}
	return cookieOf(t, rec)
}

func cookieOf(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return []string{"Cookie", c.Name + "=" + c.Value}
		}
	}
	t.Fatalf("no session cookie in response: %v", rec.Header())
	return nil
}

func postForm(t *testing.T, h http.Handler, target string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, h, "POST", target, form.Encode(),
		append([]string{"Content-Type", "application/x-www-form-urlencoded"}, headers...)...)
}

// newTestHandler returns the API handler, signing requests automatically.
func newTestHandler(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	h, st := newTestHandlers(t, Options{})
	return h.signed(), st
}

// newAdminHandler returns the admin handler and the Cookie header pair of a
// signed-in session.
func newAdminHandler(t *testing.T) (http.Handler, *store.Store, []string) {
	t.Helper()
	h, st := newTestHandlers(t, Options{})
	return h.admin, st, signIn(t, h.admin, st)
}

func do(t *testing.T, h http.Handler, method, target, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://localhost:12345"+target, strings.NewReader(body))
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPILifecycle(t *testing.T) {
	h, _ := newTestHandler(t)

	rec := do(t, h, "POST", "/credentials",
		`{"name":"MyWebService","description":"a description","format":"json","credentials":"{\"user\":\"bob\"}"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created store.Credential
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if loc := rec.Header().Get("Location"); loc != "/credentials/1" {
		t.Errorf("Location = %q", loc)
	}

	rec = do(t, h, "GET", "/credentials/1", "")
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || got["credentials"] != `{"user":"bob"}` || got["name"] != "MyWebService" || got["id"] != float64(1) {
		t.Fatalf("get: %d %v", rec.Code, got)
	}

	rec = do(t, h, "GET", "/credentials/1/raw", "")
	if rec.Body.String() != `{"user":"bob"}` || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("raw: %q %q", rec.Body, rec.Header().Get("Content-Type"))
	}
	rec = do(t, h, "GET", "/by-name/MyWebService/raw", "")
	if rec.Body.String() != `{"user":"bob"}` {
		t.Fatalf("raw by name: %q", rec.Body)
	}

	rec = do(t, h, "GET", "/credentials", "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "bob") {
		t.Fatalf("list must not expose content: %d %s", rec.Code, rec.Body)
	}

	rec = do(t, h, "PUT", "/credentials/1", `{"name":"MyWebService","format":"txt","credentials":"new"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"new"`) {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}

	if rec = do(t, h, "DELETE", "/credentials/1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec = do(t, h, "GET", "/credentials/1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", rec.Code)
	}
}

func TestAPIFormatFromFilename(t *testing.T) {
	h, _ := newTestHandler(t)
	for i, tt := range []struct{ body, want string }{
		{`{"name":"a","filename":"values.yml","credentials":"a: 1"}`, "yaml"},
		{`{"name":"b","filename":"notes","credentials":"x"}`, "txt"},
		// An explicit format wins over the file name.
		{`{"name":"c","format":"txt","filename":"x.json","credentials":"{"}`, "txt"},
		{`{"name":"d","credentials":"x"}`, "txt"},
	} {
		rec := do(t, h, "POST", "/credentials", tt.body)
		var c store.Credential
		if err := json.Unmarshal(rec.Body.Bytes(), &c); rec.Code != http.StatusCreated || err != nil || string(c.Format) != tt.want {
			t.Errorf("%d: %d %s, want format %s", i, rec.Code, rec.Body, tt.want)
		}
	}
	// The deduced format is validated like an explicit one.
	if rec := do(t, h, "POST", "/credentials", `{"name":"e","filename":"x.json","credentials":"{"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid deduced json: %d %s", rec.Code, rec.Body)
	}
	// The file name is not stored.
	if rec := do(t, h, "GET", "/credentials/1", ""); strings.Contains(rec.Body.String(), "values.yml") {
		t.Errorf("filename stored: %s", rec.Body)
	}
}

func TestAPIErrors(t *testing.T) {
	h, _ := newTestHandler(t)
	tests := []struct {
		name, method, target, body string
		want                       int
	}{
		{"invalid id", "GET", "/credentials/abc", "", http.StatusBadRequest},
		{"negative id", "GET", "/credentials/-1", "", http.StatusBadRequest},
		{"not found", "GET", "/credentials/42", "", http.StatusNotFound},
		{"unknown name", "GET", "/by-name/nope", "", http.StatusNotFound},
		{"invalid json", "POST", "/credentials", "{", http.StatusBadRequest},
		{"unknown field", "POST", "/credentials", `{"name":"a","id":5}`, http.StatusBadRequest},
		{"trailing data", "POST", "/credentials", `{"name":"a"} {}`, http.StatusBadRequest},
		{"invalid format", "POST", "/credentials", `{"name":"a","format":"json","credentials":"{"}`, http.StatusBadRequest},
		{"missing name", "POST", "/credentials", `{"credentials":"x"}`, http.StatusBadRequest},
		{"too large", "POST", "/credentials", `{"name":"a","credentials":"` + strings.Repeat("a", maxBodySize) + `"}`, http.StatusRequestEntityTooLarge},
		{"wrong method", "PATCH", "/credentials/1", "", http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, h, tt.method, tt.target, tt.body)
			if rec.Code != tt.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
		})
	}

	rec := do(t, h, "POST", "/credentials", `{"name":"a"}`, "Content-Type", "text/plain")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong content type: %d", rec.Code)
	}
}

func TestRejectsNonLocalHost(t *testing.T) {
	h, _ := newTestHandlers(t, Options{AllowedHosts: []string{"vault.example"}})
	api := h.signed()
	for host, want := range map[string]int{
		"localhost:12345":      http.StatusOK,
		"LOCALHOST":            http.StatusOK,
		"127.0.0.1:12345":      http.StatusOK,
		"[::1]:12345":          http.StatusOK,
		"vault.example":        http.StatusOK,
		"VAULT.example:443":    http.StatusOK,
		"vault.example.":       http.StatusOK,
		"evil.com":             http.StatusForbidden,
		"evil.com:12345":       http.StatusForbidden,
		"localhost.evil":       http.StatusForbidden,
		"vault.example.evil":   http.StatusForbidden,
		"sub.vault.example":    http.StatusForbidden,
		"192.168.1.10:123":     http.StatusForbidden,
		"":                     http.StatusForbidden,
		"[::ffff:127.0.0.1]:1": http.StatusOK,
	} {
		for name, handler := range map[string]http.Handler{"api": api, "admin": h.admin} {
			target := "/credentials"
			if name == "admin" {
				target = "/admin/login"
			}
			req := httptest.NewRequest("GET", target, nil)
			req.Host = host
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s: Host %q: got %d, want %d", name, host, rec.Code, want)
			}
		}
	}
}

func TestListenersAreSeparate(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	if rec := do(t, h.signed(), "GET", "/admin", ""); rec.Code != http.StatusNotFound {
		t.Errorf("admin on the API listener: got %d, want 404", rec.Code)
	}
	cookie := signIn(t, h.admin, st)
	if rec := do(t, h.admin, "GET", "/credentials", "", cookie...); rec.Code != http.StatusNotFound {
		t.Errorf("API on the admin listener: got %d, want 404", rec.Code)
	}
	if rec := do(t, h.admin, "GET", "/", "", cookie...); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" {
		t.Errorf("admin root: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.1/32")}
	tests := []struct {
		name, remote string
		xff          []string
		trusted      []netip.Prefix
		want         string
	}{
		{"no proxy configured", "203.0.113.7:4000", []string{"1.2.3.4"}, nil, "203.0.113.7"},
		{"untrusted peer ignores XFF", "203.0.113.7:4000", []string{"1.2.3.4"}, trusted, "203.0.113.7"},
		{"trusted proxy", "127.0.0.1:4000", []string{"198.51.100.1"}, trusted, "198.51.100.1"},
		{"forged leftmost entry", "127.0.0.1:4000", []string{"6.6.6.6, 198.51.100.1"}, trusted, "198.51.100.1"},
		{"proxy chain", "127.0.0.1:4000", []string{"198.51.100.1, 10.1.2.3"}, trusted, "198.51.100.1"},
		{"multiple headers", "127.0.0.1:4000", []string{"6.6.6.6", "198.51.100.1"}, trusted, "198.51.100.1"},
		{"malformed entry", "127.0.0.1:4000", []string{"198.51.100.1, garbage"}, trusted, "127.0.0.1"},
		{"missing header", "127.0.0.1:4000", nil, trusted, "127.0.0.1"},
		{"all trusted", "127.0.0.1:4000", []string{"10.0.0.1"}, trusted, "10.0.0.1"},
		{"ipv4-mapped peer", "[::ffff:127.0.0.1]:4000", []string{"198.51.100.1"}, trusted, "198.51.100.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := clientIP(req, tt.trusted); got != tt.want {
				t.Errorf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRejectsCrossOriginWrites(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	if err := st.Create(context.Background(), &store.Credential{Name: "keep", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, "POST", "/admin/1/delete", "",
		append([]string{"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"}, cookie...)...)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site delete: got %d, want 403", rec.Code)
	}
	if _, err := st.Get(context.Background(), 1); err != nil {
		t.Fatalf("credential was deleted: %v", err)
	}
	// Same-origin browser requests are allowed.
	rec = do(t, h, "POST", "/admin/1/delete", "", append([]string{"Sec-Fetch-Site", "same-origin"}, cookie...)...)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("same-origin delete: got %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h, _ := newTestHandlers(t, Options{})
	for target, handler := range map[string]http.Handler{"/admin/login": h.admin, "/credentials": h.api} {
		rec := do(t, handler, "GET", target, "")
		for k, v := range map[string]string{
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
		} {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", target, k, got, v)
			}
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: missing CSP", target)
		}
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: HSTS must not be sent over plain HTTP", target)
		}
	}
	// HSTS is sent over TLS only.
	req := httptest.NewRequest("GET", "https://localhost/credentials", nil)
	rec := httptest.NewRecorder()
	h.api.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("missing HSTS over TLS")
	}

	// Rejected requests get the headers too.
	req = httptest.NewRequest("GET", "/admin", nil)
	req.Host = "evil.com"
	rec = httptest.NewRecorder()
	h.admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("rejected request: %d, X-Frame-Options=%q", rec.Code, rec.Header().Get("X-Frame-Options"))
	}
}

func TestAdminForms(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	form := url.Values{
		"name":        {"FormSvc"},
		"description": {"<script>alert(1)</script>"},
		"format":      {"yaml"},
		"credentials": {"user: bob\r\npass: x\r\n"},
	}
	ct := append([]string{"Content-Type", "application/x-www-form-urlencoded"}, cookie...)

	rec := do(t, h, "POST", "/admin/new", form.Encode(), ct...)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	c, err := st.GetByName(ctx, "FormSvc")
	if err != nil {
		t.Fatal(err)
	}
	if c.Content != "user: bob\npass: x\n" {
		t.Errorf("CRLF not normalized: %q", c.Content)
	}

	rec = do(t, h, "GET", "/admin", "", cookie...)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "FormSvc") {
		t.Fatalf("list: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
		t.Error("description is not HTML-escaped")
	}

	rec = do(t, h, "GET", "/admin/1", "", cookie...)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "user: bob") {
		t.Fatalf("edit page: %d", rec.Code)
	}

	form.Set("format", "json") // content is not valid JSON
	rec = do(t, h, "POST", "/admin/1", form.Encode(), ct...)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid JSON") {
		t.Fatalf("invalid update: %d", rec.Code)
	}

	if rec = do(t, h, "GET", "/admin/99", "", cookie...); rec.Code != http.StatusNotFound {
		t.Fatalf("missing credential page: %d", rec.Code)
	}
}
