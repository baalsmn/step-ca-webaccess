package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/smallstep/nosql"
)

func makeCert(t *testing.T, serial int64, cn string, nb, na time.Time) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		DNSNames: []string{cn}, NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// writeStepDB writes a badgerv2 database the same way step-ca does.
func writeStepDB(t *testing.T, dir string) {
	t.Helper()
	db, err := nosql.New("badgerv2", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, b := range [][]byte{bucketCerts, bucketCertsData, bucketRevoked} {
		if err := db.CreateTable(b); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	put := func(serial int64, cn string, nb, na time.Time) {
		key := []byte(big.NewInt(serial).String())
		if err := db.Set(bucketCerts, key, makeCert(t, serial, cn, nb, na)); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(map[string]any{"provisioner": map[string]string{"id": "x", "name": "admin", "type": "JWK"}})
		db.Set(bucketCertsData, key, data)
	}
	put(1001, "valid.example", now.Add(-time.Hour), now.Add(24*time.Hour))
	put(1002, "expired.example", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	put(1003, "revoked.example", now.Add(-2*time.Hour), now.Add(24*time.Hour))
	ri, _ := json.Marshal(map[string]any{"Serial": "1003", "Reason": "key compromise", "RevokedAt": now})
	db.Set(bucketRevoked, []byte("1003"), ri)
}

func TestLoadFromBadgerSnapshot(t *testing.T) {
	dir := t.TempDir()
	writeStepDB(t, dir)
	r, err := NewReader("badgerv2", dir, "")
	if err != nil {
		t.Fatal(err)
	}
	all, err := Load(r, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d certs, want 3", len(all))
	}
	byCN := map[string]*Cert{}
	for _, c := range all {
		byCN[c.CommonName] = c
	}
	if c := byCN["valid.example"]; c.Status != StatusValid || c.Provisioner != "admin" || c.ProvisionerType != "JWK" || c.Serial != "1001" {
		t.Fatalf("bad valid cert: %+v", c)
	}
	if byCN["expired.example"].Status != StatusExpired {
		t.Fatal("expired cert not detected")
	}
	if c := byCN["revoked.example"]; c.Status != StatusRevoked || c.RevokedReason != "key compromise" {
		t.Fatalf("revoked cert not detected: %+v", c)
	}
	if got := Filter(all, "VALID.ex", "all"); len(got) != 1 {
		t.Fatalf("filter by text: %d", len(got))
	}
	if got := Filter(all, "", StatusRevoked); len(got) != 1 {
		t.Fatalf("filter by status: %d", len(got))
	}
}

func TestSnapshotWhileSourceIsLocked(t *testing.T) {
	dir := t.TempDir()
	writeStepDB(t, dir)
	// Keep the source open (and locked) as a running step-ca would.
	db, err := nosql.New("badgerv2", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, _ := NewReader("badgerv2", dir, "")
	all, err := Load(r, time.Now())
	if err != nil {
		t.Fatalf("read while locked: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d certs", len(all))
	}
}

func TestDecodeBadgerKey(t *testing.T) {
	k := append(badgerEncode([]byte("x509_certs")), badgerEncode([]byte("42"))...)
	b, key, ok := decodeBadgerKey(k)
	if !ok || string(b) != "x509_certs" || string(key) != "42" {
		t.Fatalf("decode failed: %q %q %v", b, key, ok)
	}
	if _, _, ok := decodeBadgerKey(badgerEncode([]byte("x509_certs"))); ok {
		t.Fatal("table marker decoded as entry")
	}
}
