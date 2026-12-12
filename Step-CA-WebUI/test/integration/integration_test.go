//go:build integration

// Integration tests against a real step-ca container. Start the stack with
// scripts/integration-test.sh (which also runs these tests), or run them by
// hand against a running docker-compose.test.yml stack:
//
//	WEBUI_URL=https://127.0.0.1:18443 go test -tags integration ./test/integration/
package integration

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

var (
	baseURL     = env("WEBUI_URL", "https://127.0.0.1:18443")
	adminPass   = env("WEBUI_TEST_PASSWORD", "webui-test-password-1")
	composeFile = env("COMPOSE_FILE", "docker-compose.test.yml")
	composeDir  = env("COMPOSE_DIR", "../..")
)

func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-f", composeFile}, args...)...)
	cmd.Dir = composeDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// composeErr runs docker compose and returns the error instead of failing.
func composeErr(args ...string) (string, error) {
	cmd := exec.Command("docker", append([]string{"compose", "-f", composeFile}, args...)...)
	cmd.Dir = composeDir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// caPool fetches the test CA's root certificate from the step-ca container.
func caPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pem := compose(t, "exec", "-T", "step-ca", "cat", "/home/step/certs/root_ca.crt")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		t.Fatal("could not parse root certificate")
	}
	return pool
}

func client(t *testing.T, pool *x509.CertPool) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
}

func post(t *testing.T, c *http.Client, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", baseURL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", baseURL)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func get(t *testing.T, c *http.Client, path string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(baseURL + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func login(t *testing.T, c *http.Client) { loginAs(t, c, "admin", adminPass) }

func loginAs(t *testing.T, c *http.Client, user, pass string) {
	t.Helper()
	resp, _ := post(t, c, "/login", url.Values{"username": {user}, "password": {pass}})
	if resp.Request.URL.Path != "/certs" {
		t.Fatalf("login failed: ended on %s (%d)", resp.Request.URL.Path, resp.StatusCode)
	}
}

func TestServesHTTPSWithCertFromStepCA(t *testing.T) {
	pool := caPool(t)
	resp, err := client(t, pool).Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("TLS handshake with the test CA's root failed: %v", err)
	}
	resp.Body.Close()
	leaf := resp.TLS.PeerCertificates[0]
	if leaf.Subject.CommonName != "localhost" {
		t.Errorf("CN = %q", leaf.Subject.CommonName)
	}
	if !strings.Contains(leaf.Issuer.CommonName, "WebUI Test CA") {
		t.Errorf("issuer = %q, want the test CA's intermediate", leaf.Issuer.CommonName)
	}
	// Plain HTTP must not be served.
	if r, err := http.Get(strings.Replace(baseURL, "https://", "http://", 1) + "/healthz"); err == nil {
		r.Body.Close()
		if r.StatusCode == 200 {
			t.Error("plain HTTP request succeeded")
		}
	}
}

func TestLoginAndPasswordStorage(t *testing.T) {
	c := client(t, caPool(t))
	if resp, _ := get(t, c, "/certs"); resp.Request.URL.Path != "/login" {
		t.Fatal("certificate list reachable without login")
	}
	if resp, _ := post(t, c, "/login", url.Values{"username": {"admin"}, "password": {"wrong-password"}}); resp.StatusCode != 401 {
		t.Fatalf("wrong password: status %d", resp.StatusCode)
	}
	login(t, c)
	users := compose(t, "exec", "-T", "webui", "cat", "/data/users.json")
	if strings.Contains(users, adminPass) || !strings.Contains(users, "$argon2id$") {
		t.Fatalf("users.json does not hold only an argon2id hash:\n%s", users)
	}
}

var serialRe = regexp.MustCompile(`href="/certs/(\d+)">([^<]+)</a>`)

func TestListsCertificatesIssuedByStepCA(t *testing.T) {
	// Issue a certificate directly with step-ca, outside the web UI.
	cn := "it-" + time.Now().Format("150405") + ".example"
	compose(t, "exec", "-T", "step-ca", "step", "ca", "certificate", cn, "/tmp/it.crt", "/tmp/it.key",
		"--provisioner", "admin", "--provisioner-password-file", "/run/secrets/ca_password", "--force")
	serialOut := compose(t, "exec", "-T", "step-ca", "step", "certificate", "inspect", "/tmp/it.crt", "--format", "json")
	m := regexp.MustCompile(`"serial_number":\s*"(\d+)"`).FindStringSubmatch(serialOut)
	if m == nil {
		t.Fatalf("no serial in inspect output: %s", serialOut)
	}
	serial := m[1]
	// Revoke it with the certificate's own key (mTLS).
	compose(t, "exec", "-T", "step-ca", "step", "ca", "revoke", "--cert", "/tmp/it.crt", "--key", "/tmp/it.key",
		"--reason", "integration-test")

	c := client(t, caPool(t))
	login(t, c)
	var body string
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, body = get(t, c, "/certs?refresh=1&q="+url.QueryEscape(cn))
		if strings.Contains(body, cn) || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(body, cn) {
		t.Fatalf("certificate %s issued by step-ca not listed", cn)
	}
	// The web UI's own certificate is in the CA database too.
	_, all := get(t, c, "/certs?refresh=1&q=localhost")
	if !serialRe.MatchString(all) {
		t.Error("web UI certificate not listed")
	}
	_, detail := get(t, c, "/certs/"+serial)
	if !strings.Contains(detail, "revoked") || !strings.Contains(detail, "integration-test") {
		t.Errorf("revocation not shown on detail page")
	}
	if !strings.Contains(detail, "admin") || !strings.Contains(detail, "JWK") {
		t.Errorf("provisioner not shown on detail page")
	}
	resp, pem := get(t, c, "/certs/"+serial+"/pem")
	if resp.StatusCode != 200 || !strings.HasPrefix(pem, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("PEM download failed: %d", resp.StatusCode)
	}
}

func TestAuditLog(t *testing.T) {
	c := client(t, caPool(t))
	post(t, c, "/login", url.Values{"username": {"admin"}, "password": {"another-wrong-one"}})
	login(t, c)
	log := compose(t, "exec", "-T", "webui", "cat", "/data/audit.log")
	for _, ev := range []string{"tls.issue", "user.create", "login.failure", "login.success"} {
		if !strings.Contains(log, `"event":"`+ev+`"`) {
			t.Errorf("audit log has no %s event", ev)
		}
	}
	if strings.Contains(log, adminPass) {
		t.Error("password written to audit log")
	}
	_, page := get(t, c, "/audit")
	if !strings.Contains(page, "login.success") {
		t.Error("audit page does not show events")
	}
}
