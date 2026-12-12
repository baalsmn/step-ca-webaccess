package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected hash format %q", h)
	}
	if ok, _ := VerifyPassword("correct horse battery", h); !ok {
		t.Fatal("password did not verify")
	}
	if ok, _ := VerifyPassword("wrong", h); ok {
		t.Fatal("wrong password verified")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("hashes must be salted")
	}
	if _, err := VerifyPassword("x", "$argon2id$garbage"); err == nil {
		t.Fatal("expected error for malformed hash")
	}
}

func TestStoreNeverWritesPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "super-secret-password-123"
	h, _ := HashPassword(pw)
	if err := s.Create("admin", h); err != nil {
		t.Fatal(err)
	}
	if err := s.Create("admin", h); err != ErrExists {
		t.Fatalf("want ErrExists, got %v", err)
	}
	if err := s.Create("bad name!", h); err != ErrInvalidName {
		t.Fatalf("want ErrInvalidName, got %v", err)
	}
	if err := s.Create("x", "plaintext"); err != ErrInvalidHash {
		t.Fatalf("store must reject non-hash values, got %v", err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), pw) {
		t.Fatal("plaintext password found in store")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("users.json mode %v, want 0600", st.Mode().Perm())
	}
	if err := s.Authenticate("admin", pw); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate("admin", "nope"); err != ErrBadPassword {
		t.Fatal("bad password accepted")
	}
	if err := s.Authenticate("ghost", pw); err != ErrBadPassword {
		t.Fatal("unknown user accepted")
	}
}

func TestStoreReloadsExternalChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	server, _ := Open(path)
	cli, _ := Open(path)
	h, _ := HashPassword("another-long-password")
	if err := cli.Create("ops", h); err != nil {
		t.Fatal(err)
	}
	if err := server.Authenticate("ops", "another-long-password"); err != nil {
		t.Fatalf("server did not see user created by CLI: %v", err)
	}
}

func TestValidatePassword(t *testing.T) {
	if ValidatePassword("short") == nil {
		t.Fatal("short password accepted")
	}
	if ValidatePassword("long-enough-pass") != nil {
		t.Fatal("valid password rejected")
	}
}
