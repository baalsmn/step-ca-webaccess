package requests

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func csr(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "a.lan"}, DNSNames: []string{"a.lan", "b.lan"}}, k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestParseCSR(t *testing.T) {
	good := csr(t)
	if _, err := ParseCSR(good); err != nil {
		t.Fatal(err)
	}
	// Tamper with the body: signature check must fail.
	lines := strings.Split(good, "\n")
	b := []byte(lines[3])
	if b[10] == 'A' {
		b[10] = 'B'
	} else {
		b[10] = 'A'
	}
	lines[3] = string(b)
	if _, err := ParseCSR(strings.Join(lines, "\n")); err == nil {
		t.Fatal("tampered CSR accepted")
	}
	if _, err := ParseCSR("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"); err == nil {
		t.Fatal("certificate accepted as CSR")
	}
}

func TestLifecycleAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	s, _ := Open(path)
	r, err := s.Submit("alice", csr(t), "", "pls")
	if err != nil {
		t.Fatal(err)
	}
	if r.CommonName != "a.lan" || len(r.SANs) != 2 || r.KeyAlg != "ECDSA P-256" {
		t.Fatalf("bad parse: %+v", r)
	}
	if _, err := s.BeginApproval(r.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginApproval(r.ID, "admin2"); err != ErrNotPending {
		t.Fatal("approved twice")
	}
	// Simulate a crash mid-signing: reopening returns it to the queue.
	s2, _ := Open(path)
	if got, _ := s2.Get(r.ID); got.Status != Pending || got.LastError == "" {
		t.Fatalf("issuing request not recovered: %+v", got)
	}
	if _, err := s.SubmitRenewal("alice", r.ID, "", "", false); err == nil {
		t.Fatal("renewal of unissued request accepted")
	}
	s.FinishApproval(r.ID, "", []byte("PEM"), "42", time.Now())
	nr, err := s.SubmitRenewal("alice", r.ID, "", "", true)
	if err != nil || nr.CSR != r.CSR || !nr.RevokePrevious {
		t.Fatalf("renewal: %v %+v", err, nr)
	}
	if s.PendingCount() != 1 {
		t.Fatalf("pending = %d", s.PendingCount())
	}
}

func TestValidateNotAfter(t *testing.T) {
	for _, ok := range []string{"", "24h", "720h"} {
		if ValidateNotAfter(ok, 8760*time.Hour) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"1m", "abc", "9000h", "-5h"} {
		if ValidateNotAfter(bad, 8760*time.Hour) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
