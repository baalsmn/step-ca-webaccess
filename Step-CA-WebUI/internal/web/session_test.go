package web

import (
	"testing"
	"time"
)

func TestSessionExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newSessionStore(10*time.Minute, time.Hour)
	s.nowFunc = func() time.Time { return now }
	id, _ := s.create("admin", "1.2.3.4")
	if sess, exp := s.get(id); sess == nil || exp {
		t.Fatal("fresh session not found")
	}
	now = now.Add(9 * time.Minute)
	if sess, _ := s.get(id); sess == nil {
		t.Fatal("session expired too early")
	}
	now = now.Add(11 * time.Minute)
	if _, exp := s.get(id); !exp {
		t.Fatal("idle session not expired")
	}
	if sess, _ := s.get(id); sess != nil {
		t.Fatal("expired session still present")
	}
	// Absolute lifetime.
	id, _ = s.create("admin", "")
	expired := false
	for i := 0; i < 8 && !expired; i++ {
		now = now.Add(8 * time.Minute)
		_, expired = s.get(id)
	}
	if !expired {
		t.Fatal("session outlived max age")
	}
}

func TestDestroyUserKeepsCurrent(t *testing.T) {
	s := newSessionStore(time.Hour, time.Hour)
	a, _ := s.create("admin", "")
	b, _ := s.create("admin", "")
	c, _ := s.create("other", "")
	s.destroyUser("admin", a)
	if x, _ := s.get(a); x == nil {
		t.Fatal("current session removed")
	}
	if x, _ := s.get(b); x != nil {
		t.Fatal("other session of user kept")
	}
	if x, _ := s.get(c); x == nil {
		t.Fatal("session of another user removed")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(3, time.Minute, 5*time.Minute)
	l.nowFunc = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if l.fail("user:a") {
			t.Fatal("locked too early")
		}
	}
	if !l.fail("user:a") {
		t.Fatal("expected lockout on 3rd failure")
	}
	if _, locked := l.lockedUntil("user:a"); !locked {
		t.Fatal("not locked")
	}
	now = now.Add(6 * time.Minute)
	if _, locked := l.lockedUntil("user:a"); locked {
		t.Fatal("lock did not expire")
	}
	// Failures outside the window do not count.
	l.fail("user:b")
	l.fail("user:b")
	now = now.Add(2 * time.Minute)
	if l.fail("user:b") {
		t.Fatal("old failures counted")
	}
}
