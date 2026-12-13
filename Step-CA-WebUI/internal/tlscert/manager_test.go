package tlscert

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNeedsRenewal(t *testing.T) {
	nb := time.Unix(0, 0)
	leaf := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(24 * time.Hour)}
	if needsRenewal(leaf, nb.Add(15*time.Hour)) {
		t.Fatal("renewed too early")
	}
	if !needsRenewal(leaf, nb.Add(17*time.Hour)) {
		t.Fatal("not renewed after 2/3 of lifetime")
	}
}

func TestMatchesNames(t *testing.T) {
	m := New(Options{CommonName: "ui.lan", SANs: []string{"ui.lan", "10.0.0.5"}, Dir: t.TempDir()})
	leaf := &x509.Certificate{DNSNames: []string{"ui.lan"}, IPAddresses: []net.IP{net.ParseIP("10.0.0.5")}}
	if !m.matchesNames(leaf) {
		t.Fatal("matching cert rejected")
	}
	m.opt.SANs = append(m.opt.SANs, "new.lan")
	if m.matchesNames(leaf) {
		t.Fatal("cert missing a configured SAN accepted")
	}
}

// A bind mount of a missing root_ca.crt shows up as an empty directory.
func TestEnsureRootIgnoresDirectory(t *testing.T) {
	dir := t.TempDir()
	m := New(Options{RootCertPath: dir, Dir: t.TempDir(), StepBinary: "false"})
	if err := m.ensureRoot(context.Background()); err == nil || !strings.Contains(err.Error(), "STEP_FINGERPRINT") {
		t.Fatalf("directory accepted as root certificate: %v", err)
	}
	m = New(Options{RootCertPath: dir, Fingerprint: "abc", Dir: t.TempDir(), StepBinary: "false"})
	if err := m.ensureRoot(context.Background()); err == nil || !strings.Contains(err.Error(), "download root certificate") {
		t.Fatalf("fingerprint not used when the root mount is a directory: %v", err)
	}
	f := filepath.Join(t.TempDir(), "root_ca.crt")
	os.WriteFile(f, []byte("x"), 0o600)
	m = New(Options{RootCertPath: f, Dir: t.TempDir(), StepBinary: "false"})
	if err := m.ensureRoot(context.Background()); err != nil {
		t.Fatalf("existing root file rejected: %v", err)
	}
}
