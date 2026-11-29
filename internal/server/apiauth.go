package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/RaoH37/rvault/internal/apisig"
	"github.com/RaoH37/rvault/internal/sshkey"
	"github.com/RaoH37/rvault/internal/store"
)

const (
	// maxNonces bounds the replay cache. With MaxSkew = 60 s, it allows
	// more than 800 signed requests per second.
	maxNonces = 100_000
	// keyTouchInterval throttles last_used_at updates.
	keyTouchInterval = time.Minute
)

// nonceCache remembers the nonces of accepted requests until their
// timestamp leaves the accepted window, so that a request cannot be
// replayed.
type nonceCache struct {
	mu sync.Mutex
	m  map[string]int64 // key: fingerprint + "\x00" + nonce; value: expiry (Unix)
}

// add records key until expiry. It returns false if key was already seen,
// and full = true if the cache cannot take more entries.
func (c *nonceCache) add(key string, expiry, now int64) (ok, full bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, seen := c.m[key]; seen && exp >= now {
		return false, false
	}
	if len(c.m) >= maxNonces {
		for k, exp := range c.m {
			if exp < now {
				delete(c.m, k)
			}
		}
		if len(c.m) >= maxNonces {
			return false, true
		}
	}
	c.m[key] = expiry
	return true, false
}

type apiKeyCtxKey struct{}

// requestInfo lets inner handlers add attributes to the request log line.
type requestInfo struct {
	key string // name of the API key that signed the request
}

type requestInfoKey struct{}

func infoFrom(ctx context.Context) *requestInfo {
	info, _ := ctx.Value(requestInfoKey{}).(*requestInfo)
	return info
}

// authenticate lets through only requests signed by an active API key (see
// package apisig), and write requests only from read-write keys.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, s.opts.TrustedProxies)
		// The reason is logged, never returned: it would help an attacker.
		deny := func(reason string, attrs ...any) {
			s.logger.Warn("API authentication failed",
				append([]any{"remote", ip, "method", r.Method, "path", r.URL.Path, "reason", reason}, attrs...)...)
			w.Header().Set("WWW-Authenticate", apisig.Scheme)
			writeJSON(w, http.StatusUnauthorized, errorResponse{"unauthorized"})
		}

		header := r.Header.Get("Authorization")
		if header == "" {
			deny("missing Authorization header")
			return
		}
		p, err := apisig.Parse(header)
		if err != nil {
			deny(err.Error())
			return
		}

		now := s.now()
		ts := time.Unix(p.Timestamp, 0)
		if skew := now.Sub(ts); skew > apisig.MaxSkew || skew < -apisig.MaxSkew {
			deny("timestamp outside the accepted window", "skew", skew.Round(time.Second))
			return
		}
		// Nonces are kept in memory: refuse requests signed before this
		// process started, which could otherwise be replayed after a restart.
		if p.Timestamp < s.started.Unix() {
			deny("timestamp before server start")
			return
		}

		key, err := s.store.KeyByFingerprint(r.Context(), p.KeyID)
		switch {
		case errors.Is(err, store.ErrKeyNotFound):
			deny("unknown or revoked key", "keyid", p.KeyID)
			return
		case errors.Is(err, store.ErrCorrupted):
			s.logger.Error("API key failed its integrity check", "keyid", p.KeyID, "err", err)
			deny("key failed its integrity check", "keyid", p.KeyID)
			return
		case err != nil:
			s.writeError(w, r, err)
			return
		}
		if key.ExpiredAt(now) {
			deny("expired key", "key", key.Name, "expired_at", key.ExpiresAt)
			return
		}
		pub, err := key.ParseKey()
		if err != nil {
			s.writeError(w, r, err)
			return
		}

		// The body is read in full (bounded) before verification: its
		// digest is part of the signed string.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				s.writeError(w, r, err)
				return
			}
			writeJSON(w, http.StatusBadRequest, errorResponse{"cannot read request body"})
			return
		}
		digest := apisig.Digest(body)
		if cd := r.Header.Get("Content-Digest"); cd != "" && cd != digest {
			deny("Content-Digest does not match the body", "key", key.Name)
			return
		}

		msg := apisig.Canonical(r.Method, r.URL.RequestURI(), r.Host, p, digest)
		if err := sshkey.Verify(pub.PublicKey(), apisig.Namespace, []byte(msg), p.Signature); err != nil {
			deny("invalid signature", "key", key.Name)
			return
		}

		// Checked after the signature, so that only key holders can fill
		// the cache.
		expiry := p.Timestamp + int64(apisig.MaxSkew/time.Second) + 1
		switch ok, full := s.nonces.add(p.KeyID+"\x00"+p.Nonce, expiry, now.Unix()); {
		case full:
			s.logger.Error("API nonce cache full")
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{"server busy, try again"})
			return
		case !ok:
			deny("replayed request (nonce already used)", "key", key.Name)
			return
		}

		if info := infoFrom(r.Context()); info != nil {
			info.key = key.Name
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !key.Permission.CanWrite() {
			s.logger.Warn("API write refused: read-only key", "remote", ip, "key", key.Name, "method", r.Method, "path", r.URL.Path)
			writeJSON(w, http.StatusForbidden, errorResponse{"this key is read-only"})
			return
		}
		s.touchKey(r.Context(), key.ID, now)

		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), apiKeyCtxKey{}, key)))
	})
}

// touchKey records the key usage, at most once per keyTouchInterval.
func (s *Server) touchKey(ctx context.Context, id int64, now time.Time) {
	s.touchMu.Lock()
	last, ok := s.touched[id]
	if ok && now.Sub(last) < keyTouchInterval {
		s.touchMu.Unlock()
		return
	}
	s.touched[id] = now
	s.touchMu.Unlock()
	if err := s.store.KeyTouch(ctx, id, now); err != nil {
		s.logger.Warn("record API key usage", "key_id", id, "err", err)
	}
}
