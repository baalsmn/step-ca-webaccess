// Package users stores web UI accounts. Passwords are kept only as Argon2id
// hashes in PHC string format; the plaintext never touches disk.
package users

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP recommendation: m=19MiB,t=2 minimum; we use more).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16

	// MinPasswordLength is enforced on every password set through the UI or CLI.
	MinPasswordLength = 12
)

var (
	ErrNotFound     = errors.New("user not found")
	ErrExists       = errors.New("user already exists")
	ErrBadPassword  = errors.New("invalid username or password")
	ErrWeakPassword = fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	ErrInvalidName  = errors.New("username may contain letters, digits, '.', '_', '-' (1-64 chars)")
	ErrInvalidHash  = errors.New("invalid password hash")
	usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	dummyHash, _    = HashPassword("timing-equaliser-not-a-real-password")
)

// Roles. Accounts created before roles existed have no role and are admins.
const (
	RoleAdmin     = "admin"     // everything: approve, revoke, renew, audit log
	RoleRequester = "requester" // submit and follow own requests, view the certificate list
)

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleRequester }

// User is a stored account.
type User struct {
	Username     string    `json:"username"`
	Role         string    `json:"role,omitempty"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
	PasswordSet  time.Time `json:"password_set_at"`
}

// Store is a JSON-file backed user store, safe for concurrent use.
type Store struct {
	path  string
	mu    sync.RWMutex
	users map[string]*User
	mtime time.Time
}

// Open loads (or creates) the user store at path.
func Open(path string) (*Store, error) {
	s := &Store{path: path, users: map[string]*User{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// loadLocked (re)reads the file. Missing file means an empty store.
func (s *Store) loadLocked() error {
	st, err := os.Stat(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var list []*User
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	s.users = map[string]*User{}
	for _, u := range list {
		s.users[u.Username] = u
	}
	s.mtime = st.ModTime()
	return nil
}

// refresh picks up changes made by the CLI (`webui user ...`) while the
// server is running.
func (s *Store) refresh() {
	st, err := os.Stat(s.path)
	if err != nil {
		return
	}
	s.mu.RLock()
	same := st.ModTime().Equal(s.mtime)
	s.mu.RUnlock()
	if same {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		os.Stderr.WriteString("users: reload failed: " + err.Error() + "\n")
	}
}

// Count returns the number of accounts.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users)
}

// List returns usernames, sorted.
func (s *Store) List() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.users))
	for n := range s.users {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Get returns a copy of the user with its effective role.
func (s *Store) Get(username string) (*User, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return nil, ErrNotFound
	}
	c := *u
	if c.Role == "" {
		c.Role = RoleAdmin
	}
	return &c, nil
}

// SetRole changes a user's role.
func (s *Store) SetRole(username, role string) error {
	s.refresh()
	if !ValidRole(role) {
		return fmt.Errorf("unknown role %q", role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrNotFound
	}
	u.Role = role
	return s.saveLocked()
}

// Create adds a user with an already computed hash.
func (s *Store) Create(username, hash, role string) error {
	s.refresh()
	if !usernamePattern.MatchString(username) {
		return ErrInvalidName
	}
	if !ValidRole(role) {
		return fmt.Errorf("unknown role %q", role)
	}
	if _, err := parseHash(hash); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[username]; ok {
		return ErrExists
	}
	now := time.Now().UTC()
	s.users[username] = &User{Username: username, Role: role, PasswordHash: hash, CreatedAt: now, PasswordSet: now}
	return s.saveLocked()
}

// SetPasswordHash replaces the hash of an existing user.
func (s *Store) SetPasswordHash(username, hash string) error {
	s.refresh()
	if _, err := parseHash(hash); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = hash
	u.PasswordSet = time.Now().UTC()
	return s.saveLocked()
}

// Delete removes a user.
func (s *Store) Delete(username string) error {
	s.refresh()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[username]; !ok {
		return ErrNotFound
	}
	delete(s.users, username)
	return s.saveLocked()
}

// Authenticate checks a username/password pair. It always performs one hash
// computation so that unknown usernames cannot be detected by timing.
func (s *Store) Authenticate(username, password string) error {
	s.refresh()
	s.mu.RLock()
	u, ok := s.users[username]
	hash := dummyHash
	if ok {
		hash = u.PasswordHash
	}
	s.mu.RUnlock()
	match, err := VerifyPassword(password, hash)
	if err != nil || !match || !ok {
		return ErrBadPassword
	}
	return nil
}

func (s *Store) saveLocked() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, b, 0o600); err != nil {
		return err
	}
	if st, err := os.Stat(s.path); err == nil {
		s.mtime = st.ModTime()
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ValidatePassword enforces the password policy.
func ValidatePassword(pw string) error {
	if len([]rune(pw)) < MinPasswordLength {
		return ErrWeakPassword
	}
	return nil
}

// HashPassword returns an Argon2id PHC string:
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

type phc struct {
	m    uint32
	t    uint32
	p    uint8
	salt []byte
	key  []byte
}

func parseHash(h string) (*phc, error) {
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return nil, ErrInvalidHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return nil, ErrInvalidHash
	}
	p := &phc{}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.m, &p.t, &p.p); err != nil {
		return nil, ErrInvalidHash
	}
	if p.m == 0 || p.m > 1<<22 || p.t == 0 || p.t > 20 || p.p == 0 {
		return nil, ErrInvalidHash
	}
	var err error
	enc := base64.RawStdEncoding
	if p.salt, err = enc.DecodeString(parts[4]); err != nil || len(p.salt) < 8 {
		return nil, ErrInvalidHash
	}
	if p.key, err = enc.DecodeString(parts[5]); err != nil || len(p.key) < 16 {
		return nil, ErrInvalidHash
	}
	return p, nil
}

// VerifyPassword compares pw with an Argon2id PHC hash in constant time.
func VerifyPassword(pw, hash string) (bool, error) {
	p, err := parseHash(hash)
	if err != nil {
		return false, err
	}
	key := argon2.IDKey([]byte(pw), p.salt, p.t, p.m, p.p, uint32(len(p.key)))
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}

// RandomPassword generates a URL-safe random password.
func RandomPassword() string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
