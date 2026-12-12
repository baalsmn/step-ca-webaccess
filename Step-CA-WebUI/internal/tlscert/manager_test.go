package tlscert

import (
	"crypto/x509"
	"net"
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
