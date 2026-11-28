package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/RaoH37/credentials/internal/store"
)

// maxFormSize bounds the login and account forms.
const maxFormSize = 64 << 10

// argonWait bounds how long a login waits for the password-hashing slot.
const argonWait = 10 * time.Second

type ctxKey int

const sessionKey ctxKey = iota

// currentSession returns the session attached by requireSession.
func currentSession(r *http.Request) (session, string, bool) {
	v, ok := r.Context().Value(sessionKey).(sessionRef)
	return v.session, v.id, ok
}

type sessionRef struct {
	session
	id string
}

// requireSession lets through only requests with a valid session. Sessions
// opened with the bootstrap credentials may only reach the account page.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		sess, ok := s.sessions.get(c.Value)
		if !ok {
			clearSessionCookie(w)
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		if sess.mustChange && r.URL.Path != "/admin/account" && r.URL.Path != "/admin/logout" {
			http.Redirect(w, r, "/admin/account", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), sessionKey, sessionRef{sess, c.Value})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// acquireArgon waits for the single password-hashing slot: Argon2 uses
// 64 MiB per call, so concurrent login attempts must not multiply it.
func (s *Server) acquireArgon(ctx context.Context) (release func(), err error) {
	t := time.NewTimer(argonWait)
	defer t.Stop()
	select {
	case s.argon <- struct{}{}:
		return func() { <-s.argon }, nil
	case <-t.C:
		return nil, errBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var errBusy = errors.New("server busy")

func (s *Server) audit(r *http.Request, event string, attrs ...any) {
	s.logger.Info("audit", append([]any{"event", event, "remote", clientIP(r, s.opts.TrustedProxies)}, attrs...)...)
}

func parseSmallForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := r.ParseForm(); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return &store.ValidationError{Msg: "invalid form data"}
	}
	return nil
}

// throttled renders a "too many attempts" response if client is locked.
func (s *Server) throttled(w http.ResponseWriter, r *http.Request, page string, d pageData) bool {
	wait, ok := s.limiter.allow(clientIP(r, s.opts.TrustedProxies))
	if ok {
		return false
	}
	secs := int(math.Ceil(wait.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	d.Error = fmt.Sprintf("Too many failed attempts. Try again in %d s.", secs)
	s.render(w, r, http.StatusTooManyRequests, page, d)
	return true
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if _, ok := s.sessions.get(c.Value); ok {
			http.Redirect(w, r, "/admin", http.StatusSeeOther)
			return
		}
	}
	s.render(w, r, http.StatusOK, "login.html", pageData{
		Title: "Sign in",
		Flash: flashMessages[r.URL.Query().Get("ok")],
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	d := pageData{Title: "Sign in"}
	if s.throttled(w, r, "login.html", d) {
		return
	}
	if err := parseSmallForm(w, r); err != nil {
		s.adminError(w, r, err)
		return
	}
	login := r.PostFormValue("login")
	password := []byte(r.PostFormValue("password"))
	defer clear(password)
	d.LoginValue = login

	release, err := s.acquireArgon(r.Context())
	if err != nil {
		s.busy(w, r, err)
		return
	}
	bootstrap, err := s.store.AdminVerify(r.Context(), login, password)
	release()
	ip := clientIP(r, s.opts.TrustedProxies)
	switch {
	case errors.Is(err, store.ErrBadLogin):
		s.limiter.failure(ip)
		// The attempted login is not logged: it may be a mistyped password.
		s.audit(r, "admin_login", "outcome", "failure")
		d.Error = "Invalid login or password."
		s.render(w, r, http.StatusUnauthorized, "login.html", d)
		return
	case err != nil:
		s.adminError(w, r, err)
		return
	}
	s.limiter.success(ip)

	// A new session ID on every login prevents session fixation.
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessions.delete(c.Value)
	}
	id, err := s.sessions.create(login, bootstrap)
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	setSessionCookie(w, id)
	s.audit(r, "admin_login", "outcome", "success", "login", login, "bootstrap", bootstrap)
	if bootstrap {
		http.Redirect(w, r, "/admin/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sess, id, _ := currentSession(r)
	s.sessions.delete(id)
	clearSessionCookie(w)
	s.audit(r, "admin_logout", "login", sess.login)
	http.Redirect(w, r, "/admin/login?ok=logout", http.StatusSeeOther)
}

func (s *Server) accountForm(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := currentSession(r)
	s.render(w, r, http.StatusOK, "account.html", pageData{Title: "Account", LoginValue: sess.login})
}

func (s *Server) accountUpdate(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := currentSession(r)
	d := pageData{Title: "Account", LoginValue: sess.login}
	if s.throttled(w, r, "account.html", d) {
		return
	}
	if err := parseSmallForm(w, r); err != nil {
		s.adminError(w, r, err)
		return
	}
	current := []byte(r.PostFormValue("current_password"))
	newPassword := []byte(r.PostFormValue("new_password"))
	confirm := r.PostFormValue("confirm_password")
	defer clear(current)
	defer clear(newPassword)
	newLogin := r.PostFormValue("login")
	d.LoginValue = newLogin

	fail := func(status int, msg string) {
		d.Error = msg
		s.render(w, r, status, "account.html", d)
	}
	if string(newPassword) != confirm {
		fail(http.StatusBadRequest, "The new passwords do not match.")
		return
	}
	if len(newPassword) == 0 && sess.mustChange {
		fail(http.StatusBadRequest, "Choose a new password: the database passphrase cannot stay the admin password.")
		return
	}

	release, err := s.acquireArgon(r.Context())
	if err != nil {
		s.busy(w, r, err)
		return
	}
	defer release()

	// Re-authenticate: a stolen session alone must not take over the account.
	ip := clientIP(r, s.opts.TrustedProxies)
	if _, err := s.store.AdminVerify(r.Context(), sess.login, current); err != nil {
		if errors.Is(err, store.ErrBadLogin) {
			s.limiter.failure(ip)
			s.audit(r, "admin_account_update", "outcome", "failure", "login", sess.login)
			fail(http.StatusForbidden, "The current password is incorrect.")
			return
		}
		s.adminError(w, r, err)
		return
	}
	s.limiter.success(ip)

	// Changing only the login keeps the current password.
	password := newPassword
	if len(password) == 0 {
		password = current
	}
	if err := s.store.AdminSet(r.Context(), newLogin, password); err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			fail(http.StatusBadRequest, ve.Error())
			return
		}
		s.adminError(w, r, err)
		return
	}
	login, _, err := s.store.AdminLogin(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}

	// Every other session is ended; this browser gets a fresh one.
	s.sessions.deleteAll()
	id, err := s.sessions.create(login, false)
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	setSessionCookie(w, id)
	s.audit(r, "admin_account_update", "outcome", "success", "old_login", sess.login, "login", login,
		"password_changed", len(newPassword) > 0)
	http.Redirect(w, r, "/admin?ok=account", http.StatusSeeOther)
}

func (s *Server) busy(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errBusy) {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "server busy, try again", http.StatusServiceUnavailable)
		return
	}
	// The client went away.
	s.logger.Debug("request cancelled", "path", r.URL.Path, "err", err)
}
