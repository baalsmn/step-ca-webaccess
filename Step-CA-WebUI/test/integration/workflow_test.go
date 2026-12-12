//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrf(t *testing.T, c *http.Client) string {
	t.Helper()
	_, body := get(t, c, "/account")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no CSRF token")
	}
	return m[1]
}

const requesterPass = "requester-password-1"

var requesterOnce sync.Once

// requester creates the "alice" requester account through the CLI once.
func requester(t *testing.T) *http.Client {
	t.Helper()
	requesterOnce.Do(func() {
		cmd := exec.Command("docker", "compose", "-f", composeFile, "exec", "-T", "webui", "webui", "user", "add", "alice", "requester")
		cmd.Dir = composeDir
		cmd.Stdin = strings.NewReader(requesterPass + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("create requester: %v\n%s", err, out)
		}
	})
	c := client(t, caPool(t))
	loginAs(t, c, "alice", requesterPass)
	return c
}

func newCSR(t *testing.T, cn string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func submit(t *testing.T, c *http.Client, csr, notAfter string) string {
	t.Helper()
	resp, body := post(t, c, "/requests", url.Values{"csrf": {csrf(t, c)}, "csr": {csr}, "not_after": {notAfter}})
	if !strings.HasPrefix(resp.Request.URL.Path, "/requests/") || resp.Request.URL.Path == "/requests/" {
		t.Fatalf("submit failed (%d): %s", resp.StatusCode, body)
	}
	return strings.TrimPrefix(resp.Request.URL.Path, "/requests/")
}

var certLinkRe = regexp.MustCompile(`<dt>Certificate</dt><dd><a href="/certs/(\d+)">`)

func issuedSerial(t *testing.T, c *http.Client, id string) string {
	t.Helper()
	_, body := get(t, c, "/requests/"+id)
	m := certLinkRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("request %s shows no certificate", id)
	}
	return m[1]
}

func statusOf(t *testing.T, c *http.Client, serial string) string {
	t.Helper()
	get(t, c, "/certs?refresh=1")
	_, body := get(t, c, "/certs/"+serial)
	m := regexp.MustCompile(`<dt>Status</dt><dd><span class="badge (\w+)">`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no status for %s", serial)
	}
	return m[1]
}

func TestRequestApprovalRenewalAndRevocation(t *testing.T) {
	pool := caPool(t)
	alice := requester(t)
	admin := client(t, pool)
	login(t, admin)

	cn := "req-" + time.Now().Format("150405") + ".lan"
	id := submit(t, alice, newCSR(t, cn), "12h")

	// Requesters cannot approve; admins can.
	if resp, _ := post(t, alice, "/requests/"+id+"/approve", url.Values{"csrf": {csrf(t, alice)}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("requester approved own request: %d", resp.StatusCode)
	}
	resp, body := post(t, admin, "/requests/"+id+"/approve", url.Values{"csrf": {csrf(t, admin)}, "note": {"looks fine"}})
	if resp.Request.URL.Query().Get("ok") != "approved" {
		t.Fatalf("approval failed (%d): %s", resp.StatusCode, body)
	}
	serial := issuedSerial(t, alice, id)

	// The requester downloads a chain that verifies against the CA root.
	resp, chain := get(t, alice, "/requests/"+id+"/cert")
	if resp.StatusCode != 200 {
		t.Fatalf("download: %d", resp.StatusCode)
	}
	var certsIn []*x509.Certificate
	rest := []byte(chain)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, _ := x509.ParseCertificate(b.Bytes)
		certsIn = append(certsIn, c)
	}
	inter := x509.NewCertPool()
	for _, c := range certsIn[1:] {
		inter.AddCert(c)
	}
	if _, err := certsIn[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, DNSName: cn}); err != nil {
		t.Fatalf("issued certificate does not verify: %v", err)
	}
	if d := time.Until(certsIn[0].NotAfter); d > 13*time.Hour || d < 11*time.Hour {
		t.Errorf("requested 12h validity, got %s", d)
	}
	if st := statusOf(t, admin, serial); st != "valid" {
		t.Fatalf("issued cert status %q", st)
	}

	// Renewal that revokes the previous certificate.
	resp, _ = post(t, alice, "/requests/"+id+"/renew", url.Values{"csrf": {csrf(t, alice)}, "revoke_previous": {"yes"}})
	renewID := strings.TrimPrefix(resp.Request.URL.Path, "/requests/")
	post(t, admin, "/requests/"+renewID+"/approve", url.Values{"csrf": {csrf(t, admin)}})
	newSerial := issuedSerial(t, alice, renewID)
	if newSerial == serial {
		t.Fatal("renewal returned the same serial")
	}
	if st := statusOf(t, admin, serial); st != "revoked" {
		t.Errorf("previous certificate status %q after renewal, want revoked", st)
	}
	if st := statusOf(t, admin, newSerial); st != "valid" {
		t.Errorf("renewed certificate status %q", st)
	}

	// Admin revokes the renewed certificate from its page.
	resp, body = post(t, admin, "/certs/"+newSerial+"/revoke", url.Values{"csrf": {csrf(t, admin)},
		"reason_code": {"1"}, "reason": {"laptop stolen"}, "confirm": {"yes"}})
	if resp.Request.URL.Query().Get("ok") != "revoked" {
		t.Fatalf("revoke failed (%d): %s", resp.StatusCode, body)
	}
	if st := statusOf(t, admin, newSerial); st != "revoked" {
		t.Errorf("revoked certificate status %q", st)
	}

	log := compose(t, "exec", "-T", "webui", "cat", "/data/audit.log")
	for _, ev := range []string{"request.submit", "request.approve", "cert.revoke", "access.denied"} {
		if !strings.Contains(log, `"event":"`+ev+`"`) {
			t.Errorf("audit log has no %s event", ev)
		}
	}
}

func TestCARefusalKeepsRequestPending(t *testing.T) {
	alice := requester(t)
	admin := client(t, caPool(t))
	login(t, admin)
	// The test CA allows at most 24h.
	id := submit(t, alice, newCSR(t, "toolong.lan"), "48h")
	resp, body := post(t, admin, "/requests/"+id+"/approve", url.Values{"csrf": {csrf(t, admin)}})
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "maximum") {
		t.Fatalf("expected CA refusal, got %d", resp.StatusCode)
	}
	_, page := get(t, admin, "/requests/"+id)
	if !strings.Contains(page, `badge pending`) {
		t.Error("refused request is not pending any more")
	}
	resp, _ = post(t, admin, "/requests/"+id+"/reject", url.Values{"csrf": {csrf(t, admin)}, "note": {"too long"}})
	if resp.Request.URL.Query().Get("ok") != "rejected" {
		t.Error("reject failed")
	}
}
