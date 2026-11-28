package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RaoH37/credentials/internal/store"
)

func doFrom(t *testing.T, h http.Handler, remote string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "http://localhost:12346/admin/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantRedirect(t *testing.T, rec *httptest.ResponseRecorder, location string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusFound {
		t.Fatalf("got %d, want a redirect to %s: %s", rec.Code, location, rec.Body)
	}
	if got := rec.Header().Get("Location"); got != location {
		t.Fatalf("Location = %q, want %q", got, location)
	}
}

func TestAdminRequiresSession(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	ctx := context.Background()
	if err := st.Create(ctx, &store.Credential{Name: "keep", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/", "/admin", "/admin/new", "/admin/1", "/admin/account", "/admin/nope"} {
		wantRedirect(t, do(t, h.admin, "GET", target, ""), "/admin/login")
	}
	form := url.Values{"name": {"new"}, "credentials": {"x"}}
	wantRedirect(t, postForm(t, h.admin, "/admin/new", form), "/admin/login")
	wantRedirect(t, postForm(t, h.admin, "/admin/1/delete", nil), "/admin/login")
	wantRedirect(t, postForm(t, h.admin, "/admin/account", url.Values{"login": {"evil"}}), "/admin/login")
	if _, err := st.GetByName(ctx, "new"); err == nil {
		t.Fatal("credential created without a session")
	}
	if _, err := st.Get(ctx, 1); err != nil {
		t.Fatal("credential deleted without a session")
	}

	// Forged or unknown session IDs are rejected.
	for _, v := range []string{"x", strings.Repeat("A", sessionIDEncLen), "../../etc"} {
		rec := do(t, h.admin, "GET", "/admin", "", "Cookie", sessionCookie+"="+v)
		wantRedirect(t, rec, "/admin/login")
	}
}

func TestBootstrapFlow(t *testing.T) {
	h, _ := newTestHandlers(t, Options{})

	rec := postForm(t, h.admin, "/admin/login", url.Values{"login": {"admin"}, "password": {testPassphrase}})
	wantRedirect(t, rec, "/admin/account")
	cookie := cookieOf(t, rec)

	// Only the account page (and sign-out) is reachable.
	wantRedirect(t, do(t, h.admin, "GET", "/admin", "", cookie...), "/admin/account")
	wantRedirect(t, do(t, h.admin, "GET", "/admin/new", "", cookie...), "/admin/account")
	rec = do(t, h.admin, "GET", "/admin/account", "", cookie...)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "database passphrase") {
		t.Fatalf("account page: %d", rec.Code)
	}

	account := func(current, newPw, confirm string) *httptest.ResponseRecorder {
		return postForm(t, h.admin, "/admin/account", url.Values{
			"current_password": {current}, "login": {"maxime"},
			"new_password": {newPw}, "confirm_password": {confirm},
		}, cookie...)
	}
	for name, c := range map[string]struct {
		current, newPw, confirm string
		want                    int
	}{
		"no new password":    {testPassphrase, "", "", http.StatusBadRequest},
		"mismatch":           {testPassphrase, "a long new password", "another one", http.StatusBadRequest},
		"same as passphrase": {testPassphrase, testPassphrase, testPassphrase, http.StatusBadRequest},
		"too short":          {testPassphrase, "short", "short", http.StatusBadRequest},
		"wrong current":      {"wrong", "a long new password", "a long new password", http.StatusForbidden},
	} {
		if rec := account(c.current, c.newPw, c.confirm); rec.Code != c.want {
			t.Fatalf("%s: got %d, want %d: %s", name, rec.Code, c.want, rec.Body)
		}
	}

	rec = account(testPassphrase, "a long new password", "a long new password")
	wantRedirect(t, rec, "/admin?ok=account")
	newCookie := cookieOf(t, rec)
	if rec := do(t, h.admin, "GET", "/admin", "", newCookie...); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "maxime") {
		t.Fatalf("after setup: %d", rec.Code)
	}
	// The bootstrap session was ended.
	wantRedirect(t, do(t, h.admin, "GET", "/admin", "", cookie...), "/admin/login")
	// The passphrase no longer opens the admin interface.
	for _, user := range []string{"admin", "maxime"} {
		rec := postForm(t, h.admin, "/admin/login", url.Values{"login": {user}, "password": {testPassphrase}})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s + passphrase: got %d", user, rec.Code)
		}
	}
	login(t, h.admin, "maxime", "a long new password")
}

func TestAccountChangeLoginOnly(t *testing.T) {
	h, _, cookie := newAdminHandler(t)
	rec := postForm(t, h, "/admin/account", url.Values{
		"current_password": {testAdminPassword}, "login": {"ops"},
	}, cookie...)
	wantRedirect(t, rec, "/admin?ok=account")
	login(t, h, "ops", testAdminPassword)
	if rec := postForm(t, h, "/admin/login", url.Values{"login": {"admin"}, "password": {testAdminPassword}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old login still works: %d", rec.Code)
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	if err := st.AdminSet(context.Background(), "admin", []byte(testAdminPassword)); err != nil {
		t.Fatal(err)
	}
	rec := postForm(t, h.admin, "/admin/login", url.Values{"login": {"admin"}, "password": {testAdminPassword}})
	var c *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookie {
			c = ck
		}
	}
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/admin" ||
		c.MaxAge != 0 || !c.Expires.IsZero() || len(c.Value) != sessionIDEncLen {
		t.Fatalf("unexpected cookie: %+v", c)
	}
}

func TestSessionFixation(t *testing.T) {
	h, _, first := newAdminHandler(t)
	// Signing in again while presenting a session cookie replaces it.
	rec := postForm(t, h, "/admin/login", url.Values{"login": {"admin"}, "password": {testAdminPassword}}, first...)
	second := cookieOf(t, rec)
	if first[1] == second[1] {
		t.Fatal("session ID reused across logins")
	}
	wantRedirect(t, do(t, h, "GET", "/admin", "", first...), "/admin/login")
	if rec := do(t, h, "GET", "/admin", "", second...); rec.Code != http.StatusOK {
		t.Fatalf("new session: %d", rec.Code)
	}
}

func TestLogout(t *testing.T) {
	h, _, cookie := newAdminHandler(t)
	rec := postForm(t, h, "/admin/logout", nil, cookie...)
	wantRedirect(t, rec, "/admin/login?ok=logout")
	cleared := false
	for _, c := range rec.Result().Cookies() {
		cleared = cleared || (c.Name == sessionCookie && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("logout does not clear the cookie")
	}
	wantRedirect(t, do(t, h, "GET", "/admin", "", cookie...), "/admin/login")
	// Logout is a POST: a cross-site page cannot sign the admin out.
	if rec := do(t, h, "GET", "/admin/logout", "", cookie...); rec.Code == http.StatusSeeOther &&
		rec.Header().Get("Location") == "/admin/login?ok=logout" {
		t.Error("GET /admin/logout must not sign out")
	}
}

func TestSessionExpiry(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	cookie := signIn(t, h.admin, st)
	get := func() int { return do(t, h.admin, "GET", "/admin", "", cookie...).Code }

	// Activity extends the idle timeout...
	for range 3 {
		h.clock.advance(sessionIdleTTL - time.Minute)
		if code := get(); code != http.StatusOK {
			t.Fatalf("active session expired: %d", code)
		}
	}
	// ...but not past the idle limit.
	h.clock.advance(sessionIdleTTL + time.Second)
	if code := get(); code != http.StatusSeeOther {
		t.Fatalf("idle session still valid: %d", code)
	}

	// The absolute lifetime applies even to an active session.
	cookie = login(t, h.admin, "admin", testAdminPassword)
	for elapsed := time.Duration(0); elapsed < sessionMaxTTL-sessionIdleTTL; elapsed += 20 * time.Minute {
		h.clock.advance(20 * time.Minute)
		if code := get(); code != http.StatusOK {
			t.Fatalf("session expired after %v: %d", elapsed, code)
		}
	}
	h.clock.advance(sessionIdleTTL)
	if code := get(); code != http.StatusSeeOther {
		t.Fatalf("session older than %v still valid: %d", sessionMaxTTL, code)
	}
}

func TestLoginThrottling(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	if err := st.AdminSet(context.Background(), "admin", []byte(testAdminPassword)); err != nil {
		t.Fatal(err)
	}
	bad := url.Values{"login": {"admin"}, "password": {"wrong password"}}
	good := url.Values{"login": {"admin"}, "password": {testAdminPassword}}
	const ip = "198.51.100.7:4000"

	for i := range freeAttempts {
		if rec := doFrom(t, h.admin, ip, bad); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, rec.Code)
		}
	}
	// Locked, even with the right password.
	rec := doFrom(t, h.admin, ip, good)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("locked client: %d %v", rec.Code, rec.Header())
	}
	// Other clients are not affected.
	if rec := doFrom(t, h.admin, "198.51.100.8:4000", good); rec.Code != http.StatusSeeOther {
		t.Fatalf("other client: %d", rec.Code)
	}
	// The delay doubles with each further failure.
	h.clock.advance(baseLockout + time.Millisecond)
	if rec := doFrom(t, h.admin, ip, bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after first lockout: %d", rec.Code)
	}
	h.clock.advance(baseLockout + time.Millisecond)
	if rec := doFrom(t, h.admin, ip, good); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second lockout should last %v: %d", 2*baseLockout, rec.Code)
	}
	h.clock.advance(baseLockout)
	if rec := doFrom(t, h.admin, ip, good); rec.Code != http.StatusSeeOther {
		t.Fatalf("after second lockout: %d", rec.Code)
	}
	// A success resets the counter.
	if rec := doFrom(t, h.admin, ip, bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after success: %d", rec.Code)
	}
}

func TestGlobalLoginThrottling(t *testing.T) {
	h, st := newTestHandlers(t, Options{})
	if err := st.AdminSet(context.Background(), "admin", []byte(testAdminPassword)); err != nil {
		t.Fatal(err)
	}
	bad := url.Values{"login": {"admin"}, "password": {"wrong password"}}
	for i := range globalMaxFailures + 1 {
		doFrom(t, h.admin, fmt.Sprintf("203.0.113.%d:4000", i), bad)
	}
	good := url.Values{"login": {"admin"}, "password": {testAdminPassword}}
	if rec := doFrom(t, h.admin, "192.0.2.200:4000", good); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("global lockout: %d", rec.Code)
	}
	h.clock.advance(globalLockout + time.Second)
	if rec := doFrom(t, h.admin, "192.0.2.200:4000", good); rec.Code != http.StatusSeeOther {
		t.Fatalf("after global lockout: %d", rec.Code)
	}
}

func TestLimiterLockoutCap(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	l := newLoginLimiter(clock.now)
	for range 100 {
		l.failure("c")
		// Stay below the global limit: only the per-client cap is tested.
		l.windowFails = 0
	}
	wait, ok := l.allow("c")
	if ok || wait != maxLockout {
		t.Fatalf("wait = %v ok=%v, want %v", wait, ok, maxLockout)
	}
	// Failures are forgotten after clientMemory.
	clock.advance(clientMemory + maxLockout + time.Second)
	l.failure("c")
	if _, ok := l.allow("c"); !ok {
		t.Fatal("old failures not forgotten")
	}
}

func TestSessionStoreBounded(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	st := newSessionStore(clock.now)
	first, err := st.create("admin", false)
	if err != nil {
		t.Fatal(err)
	}
	for range maxSessions {
		clock.advance(time.Second)
		if _, err := st.create("admin", false); err != nil {
			t.Fatal(err)
		}
	}
	if len(st.m) != maxSessions {
		t.Fatalf("%d sessions, want %d", len(st.m), maxSessions)
	}
	if _, ok := st.get(first); ok {
		t.Fatal("least recently used session not evicted")
	}
}
