package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// Session is a server-side login session. The cookie only carries a random
// identifier; nothing about the user is stored client-side.
type Session struct {
	User     string
	Role     string // filled per request from the user store
	CSRF     string
	Created  time.Time
	LastSeen time.Time
	IP       string
}

type sessionStore struct {
	mu      sync.Mutex
	byID    map[string]*Session // keyed by sha256(id) so a memory dump does not leak live cookies
	idle    time.Duration
	maxAge  time.Duration
	nowFunc func() time.Time
}

func newSessionStore(idle, maxAge time.Duration) *sessionStore {
	return &sessionStore{byID: map[string]*Session{}, idle: idle, maxAge: maxAge, nowFunc: time.Now}
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashID(id string) string {
	h := sha256.Sum256([]byte(id))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// create starts a session and returns its cookie value.
func (s *sessionStore) create(user, ip string) (string, *Session) {
	id := randomToken()
	now := s.nowFunc()
	sess := &Session{User: user, CSRF: randomToken(), Created: now, LastSeen: now, IP: ip}
	s.mu.Lock()
	s.byID[hashID(id)] = sess
	s.mu.Unlock()
	return id, sess
}

// get returns the live session for id. expired is true when the id named a
// session that has just timed out.
func (s *sessionStore) get(id string) (sess *Session, expired bool) {
	if id == "" {
		return nil, false
	}
	k := hashID(id)
	now := s.nowFunc()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[k]
	if !ok {
		return nil, false
	}
	if now.Sub(sess.LastSeen) > s.idle || now.Sub(sess.Created) > s.maxAge {
		delete(s.byID, k)
		return sess, true
	}
	sess.LastSeen = now
	return sess, false
}

func (s *sessionStore) destroy(id string) {
	s.mu.Lock()
	delete(s.byID, hashID(id))
	s.mu.Unlock()
}

// destroyUser ends every session of user except keepID (used after a
// password change).
func (s *sessionStore) destroyUser(user, keepID string) {
	keep := hashID(keepID)
	s.mu.Lock()
	for k, v := range s.byID {
		if v.User == user && k != keep {
			delete(s.byID, k)
		}
	}
	s.mu.Unlock()
}

func (s *sessionStore) gc() {
	now := s.nowFunc()
	s.mu.Lock()
	for k, v := range s.byID {
		if now.Sub(v.LastSeen) > s.idle || now.Sub(v.Created) > s.maxAge {
			delete(s.byID, k)
		}
	}
	s.mu.Unlock()
}

// limiter locks out a username or a client IP after too many failed logins.
type limiter struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	lockout  time.Duration
	failures map[string][]time.Time
	locked   map[string]time.Time
	nowFunc  func() time.Time
}

func newLimiter(max int, window, lockout time.Duration) *limiter {
	return &limiter{max: max, window: window, lockout: lockout,
		failures: map[string][]time.Time{}, locked: map[string]time.Time{}, nowFunc: time.Now}
}

// lockedUntil returns the end of an active lockout for any of keys.
func (l *limiter) lockedUntil(keys ...string) (time.Time, bool) {
	now := l.nowFunc()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if until, ok := l.locked[k]; ok {
			if now.Before(until) {
				return until, true
			}
			delete(l.locked, k)
		}
	}
	return time.Time{}, false
}

// fail records a failure for each key and reports whether a new lockout began.
func (l *limiter) fail(keys ...string) bool {
	now := l.nowFunc()
	l.mu.Lock()
	defer l.mu.Unlock()
	newLock := false
	for _, k := range keys {
		recent := l.failures[k][:0]
		for _, t := range l.failures[k] {
			if now.Sub(t) < l.window {
				recent = append(recent, t)
			}
		}
		recent = append(recent, now)
		l.failures[k] = recent
		if len(recent) >= l.max {
			l.locked[k] = now.Add(l.lockout)
			delete(l.failures, k)
			newLock = true
		}
	}
	return newLock
}

func (l *limiter) succeed(keys ...string) {
	l.mu.Lock()
	for _, k := range keys {
		delete(l.failures, k)
	}
	l.mu.Unlock()
}
