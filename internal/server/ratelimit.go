package server

import (
	"sync"
	"time"
)

// Login throttling parameters.
const (
	// freeAttempts failures are allowed per client before delays apply.
	freeAttempts = 5
	// The delay doubles with each further failure, up to maxLockout.
	baseLockout = time.Second
	maxLockout  = 15 * time.Minute
	// A client's failures are forgotten after clientMemory without any.
	clientMemory = time.Hour
	maxClients   = 10_000

	// Globally, more than globalMaxFailures failures within globalWindow
	// lock every login for globalLockout. This bounds attacks spread over
	// many addresses, at the cost of a temporary denial of service.
	globalWindow      = time.Minute
	globalMaxFailures = 30
	globalLockout     = time.Minute
)

type clientState struct {
	failures    int
	lockedUntil time.Time
	last        time.Time
}

// loginLimiter throttles admin login attempts per client address and
// globally.
type loginLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	clients map[string]*clientState

	windowStart  time.Time
	windowFails  int
	globalLocked time.Time
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	return &loginLimiter{now: now, clients: make(map[string]*clientState)}
}

// allow reports whether client may attempt a login now, and otherwise how
// long it must wait.
func (l *loginLimiter) allow(client string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Before(l.globalLocked) {
		return l.globalLocked.Sub(now), false
	}
	if c, ok := l.clients[client]; ok && now.Before(c.lockedUntil) {
		return c.lockedUntil.Sub(now), false
	}
	return 0, true
}

// failure records a failed attempt.
func (l *loginLimiter) failure(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	if now.Sub(l.windowStart) > globalWindow {
		l.windowStart, l.windowFails = now, 0
	}
	l.windowFails++
	if l.windowFails > globalMaxFailures {
		l.globalLocked = now.Add(globalLockout)
		l.windowStart, l.windowFails = now, 0
	}

	c, ok := l.clients[client]
	if ok && now.Sub(c.last) > clientMemory {
		c.failures = 0
	}
	if !ok {
		if len(l.clients) >= maxClients {
			l.purgeLocked(now)
		}
		c = &clientState{}
		l.clients[client] = c
	}
	c.failures++
	c.last = now
	if n := c.failures - freeAttempts; n >= 0 {
		d := maxLockout
		if n < 20 && baseLockout<<n < maxLockout {
			d = baseLockout << n
		}
		c.lockedUntil = now.Add(d)
	}
}

// success forgets the failures of client.
func (l *loginLimiter) success(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.clients, client)
}

func (l *loginLimiter) purgeLocked(now time.Time) {
	for k, c := range l.clients {
		if now.Sub(c.last) > clientMemory && !now.Before(c.lockedUntil) {
			delete(l.clients, k)
		}
	}
	// Still full: an attacker is cycling addresses. Forgetting everybody
	// is acceptable because the global limit still applies.
	if len(l.clients) >= maxClients {
		clear(l.clients)
	}
}
