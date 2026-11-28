package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const (
	sessionCookie   = "credentials_admin"
	sessionIdleTTL  = 30 * time.Minute
	sessionMaxTTL   = 12 * time.Hour
	maxSessions     = 64
	sessionIDLen    = 32 // bytes of entropy
	sessionIDEncLen = 43 // base64url without padding
)

// session is an authenticated admin browser session.
type session struct {
	login string
	// mustChange is set for sessions opened with the bootstrap credentials:
	// only the account page is reachable until a password is set.
	mustChange bool
	created    time.Time
	lastSeen   time.Time
}

// sessionStore keeps sessions in memory: a restart logs everybody out. Keys
// are SHA-256 hashes of the session IDs, so that map lookups do not depend
// on the secret value itself.
type sessionStore struct {
	mu  sync.Mutex
	m   map[[sha256.Size]byte]*session
	now func() time.Time
}

func newSessionStore(now func() time.Time) *sessionStore {
	return &sessionStore{m: make(map[[sha256.Size]byte]*session), now: now}
}

// create starts a session and returns its ID.
func (st *sessionStore) create(login string, mustChange bool) (string, error) {
	b := make([]byte, sessionIDLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)

	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	st.purgeLocked(now)
	// Bound memory: drop the least recently used session.
	if len(st.m) >= maxSessions {
		var oldestKey [sha256.Size]byte
		var oldest time.Time
		for k, s := range st.m {
			if oldest.IsZero() || s.lastSeen.Before(oldest) {
				oldestKey, oldest = k, s.lastSeen
			}
		}
		delete(st.m, oldestKey)
	}
	st.m[sha256.Sum256([]byte(id))] = &session{login: login, mustChange: mustChange, created: now, lastSeen: now}
	return id, nil
}

// get returns the session with the given ID and extends its idle timeout.
func (st *sessionStore) get(id string) (session, bool) {
	if len(id) != sessionIDEncLen {
		return session{}, false
	}
	key := sha256.Sum256([]byte(id))
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.m[key]
	if !ok {
		return session{}, false
	}
	now := st.now()
	if expired(s, now) {
		delete(st.m, key)
		return session{}, false
	}
	s.lastSeen = now
	return *s, true
}

func (st *sessionStore) delete(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.m, sha256.Sum256([]byte(id)))
}

// deleteAll ends every session, e.g. after the admin password changed.
func (st *sessionStore) deleteAll() {
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.m)
}

func (st *sessionStore) purgeLocked(now time.Time) {
	for k, s := range st.m {
		if expired(s, now) {
			delete(st.m, k)
		}
	}
}

func expired(s *session, now time.Time) bool {
	return now.Sub(s.lastSeen) > sessionIdleTTL || now.Sub(s.created) > sessionMaxTTL
}

// setSessionCookie sends the session cookie. Secure is always set: browsers
// accept it over plain HTTP on localhost, and it is never sent in clear text
// to another host.
func setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/admin",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/admin",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}
