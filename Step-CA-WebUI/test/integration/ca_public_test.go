//go:build integration

package integration

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
)

func TestPublicCADownloadsMatchStepCA(t *testing.T) {
	c := client(t, caPool(t)) // not logged in
	want := map[string]string{
		"root":         compose(t, "exec", "-T", "step-ca", "cat", "/home/step/certs/root_ca.crt"),
		"intermediate": compose(t, "exec", "-T", "step-ca", "cat", "/home/step/certs/intermediate_ca.crt"),
	}
	for name, wantPEM := range want {
		wb, _ := pem.Decode([]byte(wantPEM))
		resp, got := get(t, c, "/ca/"+name+".crt")
		gb, _ := pem.Decode([]byte(got))
		if resp.StatusCode != 200 || gb == nil || !bytes.Equal(gb.Bytes, wb.Bytes) {
			t.Errorf("/ca/%s.crt does not match step-ca's %s certificate (status %d)", name, name, resp.StatusCode)
		}
		if _, der := get(t, c, "/ca/"+name+".der"); der != string(wb.Bytes) {
			t.Errorf("/ca/%s.der does not match", name)
		}
	}
	root, _ := pem.Decode([]byte(want["root"]))
	sum := sha256.Sum256(root.Bytes)
	fp := hex.EncodeToString(sum[:])
	stepFP := strings.TrimSpace(compose(t, "exec", "-T", "step-ca", "step", "certificate", "fingerprint", "/home/step/certs/root_ca.crt"))
	if fp != stepFP {
		t.Fatalf("fingerprint mismatch: %s vs step %s", fp, stepFP)
	}
	resp, page := get(t, c, "/ca")
	if resp.Request.URL.Path != "/ca" || !strings.Contains(page, fp) {
		t.Errorf("/ca is not public or lacks the root fingerprint")
	}
	_, chain := get(t, c, "/ca/chain.pem")
	var n int
	for rest := []byte(chain); ; n++ {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Errorf("chain.pem has %d certificates, want 2", n)
	}
}
