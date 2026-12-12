package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/requests"
)

type fakeCA struct {
	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	tpl     *x509.Certificate
	next    int64
	revoked map[string]int
	failSig bool
	caOnce  sync.Once
	root    *x509.Certificate
	inters  []*x509.Certificate
}

func newFakeCA(t *testing.T) *fakeCA {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &fakeCA{key: k, next: 100, revoked: map[string]int{},
		tpl: &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 365), IsCA: true, BasicConstraintsValid: true}}
}

func (f *fakeCA) Revoke(_ context.Context, serial string, code int, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked[serial] = code
	return nil
}

func (f *fakeCA) Sign(_ context.Context, csrPEM []byte, notAfter string) ([]byte, *x509.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSig {
		return nil, nil, errors.New("requested duration is more than the authorized maximum")
	}
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, nil, err
	}
	d := 24 * time.Hour
	if notAfter != "" {
		d, _ = time.ParseDuration(notAfter)
	}
	f.next++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(f.next), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now(), NotAfter: time.Now().Add(d)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, f.tpl, csr.PublicKey, f.key)
	if err != nil {
		return nil, nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaf, nil
}

func makeCSR(t *testing.T, cn string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (e *env) as(t *testing.T, user string) *env {
	t.Helper()
	c := &http.Client{Transport: e.ts.Client().Transport}
	c.Jar, _ = cookiejar.New(nil)
	n := &env{ts: e.ts, client: c, audit: e.audit, ca: e.ca, reqs: e.reqs}
	r := n.post(t, "/login", url.Values{"username": {user}, "password": {"initial-password-1"}}, true)
	if r.Request.URL.Path != "/certs" {
		t.Fatalf("login as %s failed", user)
	}
	return n
}

func (e *env) csrf(t *testing.T) string {
	_, body := e.get(t, "/account")
	return csrfRe.FindStringSubmatch(body)[1]
}

func TestRequestApproveFlow(t *testing.T) {
	e := newEnv(t)
	alice, admin, bob := e.as(t, "alice"), e.as(t, "admin"), e.as(t, "bob")

	// Invalid CSR is refused.
	r := alice.post(t, "/requests", url.Values{"csrf": {alice.csrf(t)}, "csr": {"garbage"}}, true)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("garbage CSR: %d", r.StatusCode)
	}
	r = alice.post(t, "/requests", url.Values{"csrf": {alice.csrf(t)}, "csr": {makeCSR(t, "app.lan")}, "not_after": {"48h"}}, true)
	if !strings.HasPrefix(r.Request.URL.Path, "/requests/") {
		t.Fatalf("submit landed on %s", r.Request.URL.Path)
	}
	id := strings.TrimPrefix(r.Request.URL.Path, "/requests/")

	// Another requester cannot see it; a requester cannot approve.
	if resp, _ := bob.get(t, "/requests/"+id); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bob sees alice's request: %d", resp.StatusCode)
	}
	if r := alice.post(t, "/requests/"+id+"/approve", url.Values{"csrf": {alice.csrf(t)}}, true); r.StatusCode != http.StatusForbidden {
		t.Fatalf("requester approved: %d", r.StatusCode)
	}
	// The admin sees it pending in the nav and approves it.
	if _, body := admin.get(t, "/requests"); !strings.Contains(body, `class="count">1<`) || !strings.Contains(body, "app.lan") {
		t.Fatal("pending request not shown to admin")
	}
	r = admin.post(t, "/requests/"+id+"/approve", url.Values{"csrf": {admin.csrf(t)}, "note": {"ok"}}, true)
	if r.Request.URL.Query().Get("ok") != "approved" {
		t.Fatalf("approve failed: %d %s", r.StatusCode, r.Request.URL)
	}
	// Approving twice is refused.
	if r := admin.post(t, "/requests/"+id+"/approve", url.Values{"csrf": {admin.csrf(t)}}, true); r.StatusCode != http.StatusConflict {
		t.Fatalf("double approve: %d", r.StatusCode)
	}
	rq, _ := e.reqs.Get(id)
	if rq.Status != requests.Approved || rq.DecidedBy != "admin" || rq.CertSerial == "" {
		t.Fatalf("request not recorded: %+v", rq)
	}
	if d := rq.CertNotAfter.Sub(time.Now()); d < 47*time.Hour || d > 49*time.Hour {
		t.Fatalf("requested validity not used: %s", d)
	}
	resp, pemBody := alice.get(t, "/requests/"+id+"/cert")
	if resp.StatusCode != 200 || !strings.HasPrefix(pemBody, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("download: %d", resp.StatusCode)
	}

	// Renewal with revocation of the old certificate.
	r = alice.post(t, "/requests/"+id+"/renew", url.Values{"csrf": {alice.csrf(t)}, "revoke_previous": {"yes"}}, true)
	renewID := strings.TrimPrefix(r.Request.URL.Path, "/requests/")
	nr, err := e.reqs.Get(renewID)
	if err != nil || nr.Kind != requests.KindRenewal || nr.RenewsID != id || nr.NotAfter != "48h" {
		t.Fatalf("renewal not queued: %v %+v", err, nr)
	}
	admin.post(t, "/requests/"+renewID+"/approve", url.Values{"csrf": {admin.csrf(t)}}, true)
	nr, _ = e.reqs.Get(renewID)
	if nr.Status != requests.Approved || nr.CertSerial == rq.CertSerial {
		t.Fatalf("renewal not issued: %+v", nr)
	}
	if code, ok := e.ca.revoked[rq.CertSerial]; !ok || code != reasonCodeSuperseded {
		t.Fatalf("old certificate not revoked as superseded: %v", e.ca.revoked)
	}

	log, _ := os.ReadFile(e.audit)
	for _, ev := range []string{"request.submit", "request.approve", "access.denied", "cert.revoke"} {
		if !strings.Contains(string(log), `"event":"`+ev+`"`) {
			t.Errorf("audit log missing %s", ev)
		}
	}
}

func TestRequestRejectAndSignFailure(t *testing.T) {
	e := newEnv(t)
	alice, admin := e.as(t, "alice"), e.as(t, "admin")
	submit := func() string {
		r := alice.post(t, "/requests", url.Values{"csrf": {alice.csrf(t)}, "csr": {makeCSR(t, "x.lan")}}, true)
		return strings.TrimPrefix(r.Request.URL.Path, "/requests/")
	}
	id := submit()
	if r := admin.post(t, "/requests/"+id+"/reject", url.Values{"csrf": {admin.csrf(t)}}, true); r.StatusCode != http.StatusBadRequest {
		t.Fatal("reject without reason accepted")
	}
	admin.post(t, "/requests/"+id+"/reject", url.Values{"csrf": {admin.csrf(t)}, "note": {"wrong name"}}, true)
	if rq, _ := e.reqs.Get(id); rq.Status != requests.Rejected || rq.DecisionNote != "wrong name" {
		t.Fatalf("not rejected: %+v", rq)
	}
	// A CA error puts the request back in the queue with the error shown.
	id = submit()
	e.ca.failSig = true
	r := admin.post(t, "/requests/"+id+"/approve", url.Values{"csrf": {admin.csrf(t)}}, true)
	if r.StatusCode != http.StatusBadGateway {
		t.Fatalf("sign failure status %d", r.StatusCode)
	}
	if rq, _ := e.reqs.Get(id); rq.Status != requests.Pending || !strings.Contains(rq.LastError, "authorized maximum") {
		t.Fatalf("failed approval not returned to queue: %+v", rq)
	}
}

func TestSeparateApprover(t *testing.T) {
	separateApprover = true
	defer func() { separateApprover = false }()
	e := newEnv(t)
	admin := e.as(t, "admin")
	r := admin.post(t, "/requests", url.Values{"csrf": {admin.csrf(t)}, "csr": {makeCSR(t, "self.lan")}}, true)
	id := strings.TrimPrefix(r.Request.URL.Path, "/requests/")
	if r := admin.post(t, "/requests/"+id+"/approve", url.Values{"csrf": {admin.csrf(t)}}, true); r.StatusCode != http.StatusForbidden {
		t.Fatalf("self-approval allowed: %d", r.StatusCode)
	}
}

func TestRevokeIsAdminOnly(t *testing.T) {
	e := newEnv(t)
	alice := e.as(t, "alice")
	if r := alice.post(t, "/certs/123/revoke", url.Values{"csrf": {alice.csrf(t)}, "reason_code": {"1"}, "confirm": {"yes"}}, true); r.StatusCode != http.StatusForbidden {
		t.Fatalf("requester revoke: %d", r.StatusCode)
	}
	if resp, _ := alice.get(t, "/audit"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("requester audit log: %d", resp.StatusCode)
	}
	if len(e.ca.revoked) != 0 {
		t.Fatal("revocation reached the CA")
	}
}

// certs returns the fake CA as root and a second self-signed cert as "intermediate".
func (f *fakeCA) certs() (*x509.Certificate, []*x509.Certificate, error) {
	f.caOnce.Do(func() { f.root, f.inters, _ = f.makeCerts() })
	return f.root, f.inters, nil
}

func (f *fakeCA) makeCerts() (*x509.Certificate, []*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, f.tpl, f.tpl, &f.key.PublicKey, f.key)
	if err != nil {
		return nil, nil, err
	}
	root, _ := x509.ParseCertificate(der)
	it := *f.tpl
	it.SerialNumber, it.Subject = big.NewInt(2), pkix.Name{CommonName: "Fake Intermediate"}
	der, _ = x509.CreateCertificate(rand.Reader, &it, f.tpl, &f.key.PublicKey, f.key)
	inter, _ := x509.ParseCertificate(der)
	return root, []*x509.Certificate{inter}, nil
}

func TestPublicCADownloads(t *testing.T) {
	e := newEnv(t) // not logged in
	resp, body := e.get(t, "/ca")
	if resp.StatusCode != 200 || resp.Request.URL.Path != "/ca" {
		t.Fatalf("/ca not public: %d %s", resp.StatusCode, resp.Request.URL.Path)
	}
	root, inters, _ := e.ca.certs()
	fp, _ := fingerprint(root)
	if !strings.Contains(body, fp) || !strings.Contains(body, "Fake Intermediate") {
		t.Fatal("fingerprint or intermediate missing on /ca")
	}
	for path, want := range map[string]string{"/ca/root.crt": "Fake CA", "/ca/intermediate.pem": "Fake Intermediate"} {
		resp, b := e.get(t, path)
		blk, _ := pem.Decode([]byte(b))
		if resp.StatusCode != 200 || blk == nil {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
		c, _ := x509.ParseCertificate(blk.Bytes)
		if c.Subject.CommonName != want {
			t.Errorf("%s served %s", path, c.Subject.CommonName)
		}
	}
	if _, b := e.get(t, "/ca/root.der"); b != string(root.Raw) {
		t.Error("root.der is not the DER root")
	}
	if _, b := e.get(t, "/ca/chain.pem"); strings.Count(b, "BEGIN CERTIFICATE") != 1+len(inters) {
		t.Error("chain.pem incomplete")
	}
	for _, bad := range []string{"/ca/key.pem", "/ca/root", "/ca/chain.der", "/ca/root.exe"} {
		if resp, _ := e.get(t, bad); resp.StatusCode != 404 {
			t.Errorf("%s: %d", bad, resp.StatusCode)
		}
	}
}
