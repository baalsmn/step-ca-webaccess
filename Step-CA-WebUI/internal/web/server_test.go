package web

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/audit"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/certs"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/requests"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/users"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/version"
)

type fakeReader struct{}

func (fakeReader) ReadBuckets(...[]byte) (map[string][]certs.Entry, error) { return nil, nil }

type env struct {
	ts     *httptest.Server
	client *http.Client
	audit  string
	ca     *fakeCA
	reqs   *requests.Store
}

// separateApprover is read by newEnv; tests that need it set it temporarily.
var separateApprover bool

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	store, _ := users.Open(filepath.Join(dir, "users.json"))
	h, _ := users.HashPassword("initial-password-1")
	store.Create("admin", h, users.RoleAdmin)
	store.Create("alice", h, users.RoleRequester)
	store.Create("bob", h, users.RoleRequester)
	al, _ := audit.Open(filepath.Join(dir, "audit.log"), nil)
	t.Cleanup(func() { al.Close() })
	reqs, _ := requests.Open(filepath.Join(dir, "requests.json"))
	fca := newFakeCA(t)
	srv, err := New(Options{Users: store, Audit: al, Certs: certs.NewCache(fakeReader{}, time.Second),
		Requests: reqs, CA: fca, RequireSeparateApprover: separateApprover, MaxValidity: 8760 * time.Hour,
		CACerts: fca.certs, Info: CAInfo{URL: "https://ca"}, SessionIdle: time.Hour, SessionMax: time.Hour,
		MaxFailures: 3, Window: time.Minute, Lockout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)
	c := ts.Client()
	c.Jar, _ = cookiejar.New(nil)
	return &env{ts: ts, client: c, audit: filepath.Join(dir, "audit.log"), ca: fca, reqs: reqs}
}

func (e *env) post(t *testing.T, path string, form url.Values, origin bool) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin {
		req.Header.Set("Origin", e.ts.URL)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (e *env) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := e.client.Get(e.ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestLoginFlowAndAudit(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.get(t, "/certs")
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("unauthenticated access not redirected, got %s", resp.Request.URL.Path)
	}
	if hsts := resp.Header.Get("Strict-Transport-Security"); hsts == "" {
		t.Fatal("missing HSTS header")
	}
	// Cross-origin POST is refused.
	r := e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"initial-password-1"}}, false)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login: %d", r.StatusCode)
	}
	r = e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"wrong"}}, true)
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", r.StatusCode)
	}
	r = e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"initial-password-1"}}, true)
	if r.Request.URL.Path != "/certs" || r.StatusCode != 200 {
		t.Fatalf("login did not land on /certs: %s %d", r.Request.URL.Path, r.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range e.client.Jar.Cookies(r.Request.URL) {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	_, body := e.get(t, "/certs")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no csrf token on page")
	}
	// Logout without CSRF token is refused.
	if r := e.post(t, "/logout", url.Values{}, true); r.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without csrf: %d", r.StatusCode)
	}
	r = e.post(t, "/logout", url.Values{"csrf": {m[1]}}, true)
	if r.Request.URL.Path != "/login" {
		t.Fatalf("logout landed on %s", r.Request.URL.Path)
	}
	if resp, _ := e.get(t, "/certs"); resp.Request.URL.Path != "/login" {
		t.Fatal("session still valid after logout")
	}
	log, _ := os.ReadFile(e.audit)
	for _, ev := range []string{audit.LoginFailure, audit.LoginSuccess, audit.Logout, audit.CSRFReject} {
		if !strings.Contains(string(log), `"event":"`+ev+`"`) {
			t.Errorf("audit log missing %s", ev)
		}
	}
	if strings.Contains(string(log), "initial-password-1") {
		t.Fatal("password leaked into audit log")
	}
}

func TestLockout(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 3; i++ {
		e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"nope"}}, true)
	}
	r := e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"initial-password-1"}}, true)
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("want 429 during lockout, got %d", r.StatusCode)
	}
	log, _ := os.ReadFile(e.audit)
	if !strings.Contains(string(log), audit.LoginLocked) {
		t.Fatal("lockout not audited")
	}
}

func TestChangePassword(t *testing.T) {
	e := newEnv(t)
	e.post(t, "/login", url.Values{"username": {"admin"}, "password": {"initial-password-1"}}, true)
	_, body := e.get(t, "/account")
	tok := csrfRe.FindStringSubmatch(body)[1]
	r := e.post(t, "/account/password", url.Values{"csrf": {tok}, "current": {"initial-password-1"},
		"new": {"short"}, "confirm": {"short"}}, true)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak password accepted: %d", r.StatusCode)
	}
	r = e.post(t, "/account/password", url.Values{"csrf": {tok}, "current": {"initial-password-1"},
		"new": {"brand-new-password-2"}, "confirm": {"brand-new-password-2"}}, true)
	if r.StatusCode != 200 || r.Request.URL.Query().Get("ok") != "changed" {
		t.Fatalf("password change failed: %d %s", r.StatusCode, r.Request.URL)
	}
	// Old password no longer works, new one does.
	e2 := &env{ts: e.ts, client: &http.Client{Transport: e.ts.Client().Transport}, audit: e.audit}
	e2.client.Jar, _ = cookiejar.New(nil)
	if r := e2.post(t, "/login", url.Values{"username": {"admin"}, "password": {"initial-password-1"}}, true); r.StatusCode != 401 {
		t.Fatalf("old password still valid: %d", r.StatusCode)
	}
	if r := e2.post(t, "/login", url.Values{"username": {"admin"}, "password": {"brand-new-password-2"}}, true); r.Request.URL.Path != "/certs" {
		t.Fatal("new password rejected")
	}
	log, _ := os.ReadFile(e.audit)
	if !strings.Contains(string(log), `"event":"password.change"`) || !strings.Contains(string(log), `"event":"password.change.failure"`) {
		t.Fatal("password change not audited")
	}
}

func TestVersionShownOnlyAfterSignIn(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/login", "/ca"} {
		if _, body := e.get(t, path); strings.Contains(body, version.Number()) {
			t.Errorf("%s shows the version without a session", path)
		}
	}
	e.post(t, "/login", url.Values{"username": {"alice"}, "password": {"initial-password-1"}}, true)
	if _, body := e.get(t, "/account"); !strings.Contains(body, "Version "+version.String()) {
		t.Error("footer does not show the version after sign-in")
	}
}
