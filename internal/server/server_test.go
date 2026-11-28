package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RaoH37/credentials/internal/store"
	"github.com/RaoH37/credentials/internal/vault"
)

type handlers struct {
	api, admin http.Handler
}

func newTestHandlers(t *testing.T, opts Options) (handlers, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"),
		[]byte("test passphrase"),
		store.WithKDFParams(vault.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return handlers{api: NewAPI(st, logger, opts), admin: NewAdmin(st, logger, opts)}, st
}

func newTestHandler(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	h, st := newTestHandlers(t, Options{})
	return h.api, st
}

func newAdminHandler(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	h, st := newTestHandlers(t, Options{})
	return h.admin, st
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
		for name, handler := range map[string]http.Handler{"api": h.api, "admin": h.admin} {
			target := "/credentials"
			if name == "admin" {
				target = "/admin"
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
	h, _ := newTestHandlers(t, Options{})
	if rec := do(t, h.api, "GET", "/admin", ""); rec.Code != http.StatusNotFound {
		t.Errorf("admin on the API listener: got %d, want 404", rec.Code)
	}
	if rec := do(t, h.admin, "GET", "/credentials", ""); rec.Code != http.StatusNotFound {
		t.Errorf("API on the admin listener: got %d, want 404", rec.Code)
	}
	if rec := do(t, h.admin, "GET", "/", ""); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" {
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
	h, st := newAdminHandler(t)
	if err := st.Create(context.Background(), &store.Credential{Name: "keep", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, "POST", "/admin/1/delete", "",
		"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site delete: got %d, want 403", rec.Code)
	}
	if _, err := st.Get(context.Background(), 1); err != nil {
		t.Fatalf("credential was deleted: %v", err)
	}
	// Same-origin browser requests are allowed.
	rec = do(t, h, "POST", "/admin/1/delete", "", "Sec-Fetch-Site", "same-origin")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("same-origin delete: got %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h, _ := newTestHandlers(t, Options{})
	for target, handler := range map[string]http.Handler{"/admin": h.admin, "/credentials": h.api} {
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
	h, st := newAdminHandler(t)
	ctx := context.Background()
	form := url.Values{
		"name":        {"FormSvc"},
		"description": {"<script>alert(1)</script>"},
		"format":      {"yaml"},
		"credentials": {"user: bob\r\npass: x\r\n"},
	}
	ct := []string{"Content-Type", "application/x-www-form-urlencoded"}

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

	rec = do(t, h, "GET", "/admin", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "FormSvc") {
		t.Fatalf("list: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
		t.Error("description is not HTML-escaped")
	}

	rec = do(t, h, "GET", "/admin/1", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "user: bob") {
		t.Fatalf("edit page: %d", rec.Code)
	}

	form.Set("format", "json") // content is not valid JSON
	rec = do(t, h, "POST", "/admin/1", form.Encode(), ct...)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid JSON") {
		t.Fatalf("invalid update: %d", rec.Code)
	}

	if rec = do(t, h, "GET", "/admin/99", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing credential page: %d", rec.Code)
	}
}
