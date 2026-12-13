// Package tlscert obtains the web UI's own HTTPS certificate from the user's
// step-ca with the `step` CLI, renews it before it expires and serves the
// current key pair to the TLS listener without a restart.
package tlscert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Options configure the manager.
type Options struct {
	StepBinary              string
	CAURL                   string
	RootCertPath            string // existing root cert; optional when Fingerprint is set
	Fingerprint             string
	Provisioner             string
	ProvisionerPasswordFile string
	CommonName              string
	SANs                    []string
	NotAfter                string
	Dir                     string // where the cert, key and downloaded root live
	CheckEvery              time.Duration
	// OnEvent is called with ("tls.issue"|"tls.renew"|"tls.error", details).
	OnEvent func(event string, success bool, details map[string]string)
}

// Manager holds the active certificate.
type Manager struct {
	opt      Options
	certFile string
	keyFile  string
	root     string
	mu       sync.RWMutex
	cert     *tls.Certificate
	leaf     *x509.Certificate
}

// New creates a manager; call Ensure before serving.
func New(opt Options) *Manager {
	if opt.StepBinary == "" {
		opt.StepBinary = "step"
	}
	if opt.CheckEvery <= 0 {
		opt.CheckEvery = 10 * time.Minute
	}
	if opt.OnEvent == nil {
		opt.OnEvent = func(string, bool, map[string]string) {}
	}
	return &Manager{
		opt:      opt,
		certFile: filepath.Join(opt.Dir, "webui.crt"),
		keyFile:  filepath.Join(opt.Dir, "webui.key"),
		root:     opt.RootCertPath,
	}
}

// RootPath returns the path of the CA root certificate in use.
func (m *Manager) RootPath() string { return m.root }

// Leaf returns the current certificate.
func (m *Manager) Leaf() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.leaf
}

// Intermediates returns the CA certificates that step-ca sent along with the
// web UI's certificate (the intermediate CA chain).
func (m *Manager) Intermediates() []*x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil
	}
	var out []*x509.Certificate
	for _, der := range m.cert.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("no certificate loaded")
	}
	return m.cert, nil
}

// Ensure makes sure a valid certificate exists, waiting for the CA to become
// reachable (up to ctx's deadline). It is called once at start-up.
func (m *Manager) Ensure(ctx context.Context) error {
	if err := os.MkdirAll(m.opt.Dir, 0o700); err != nil {
		return err
	}
	backoff := 2 * time.Second
	for {
		err := m.check(ctx, true)
		if err == nil {
			return nil
		}
		log.Printf("tls: %v (retrying in %s)", err, backoff)
		select {
		case <-ctx.Done():
			return fmt.Errorf("could not obtain web UI certificate from %s: %w", m.opt.CAURL, err)
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// Run renews the certificate in the background until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(m.opt.CheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.check(ctx, false); err != nil {
				log.Printf("tls: renewal check failed: %v", err)
			}
		}
	}
}

func (m *Manager) check(ctx context.Context, startup bool) error {
	if err := m.ensureRoot(ctx); err != nil {
		return err
	}
	leaf, err := m.load()
	switch {
	case err != nil || !m.matchesNames(leaf):
		// No usable certificate (first start, or the configured names changed).
		return m.issue(ctx)
	case needsRenewal(leaf, time.Now()):
		if rerr := m.renew(ctx); rerr != nil {
			// Renewal needs a still-valid cert; fall back to a fresh issue.
			log.Printf("tls: renew failed (%v), issuing a new certificate", rerr)
			return m.issue(ctx)
		}
		return nil
	default:
		if startup {
			log.Printf("tls: using existing certificate for %s, valid until %s", leaf.Subject.CommonName, leaf.NotAfter.Format(time.RFC3339))
		}
		return nil
	}
}

func (m *Manager) ensureRoot(ctx context.Context) error {
	if m.root != "" {
		// Docker creates an empty directory when a bind-mounted file is
		// missing on the host, so only a non-empty regular file counts.
		fi, err := os.Stat(m.root)
		if err == nil && (!fi.Mode().IsRegular() || fi.Size() == 0) {
			err = fmt.Errorf("not a certificate file")
		}
		if err == nil {
			return nil
		}
		if m.opt.Fingerprint == "" {
			return fmt.Errorf("root certificate %s: %w (mount root_ca.crt there or set STEP_FINGERPRINT)", m.root, err)
		}
	}
	dst := filepath.Join(m.opt.Dir, "root_ca.crt")
	if _, err := os.Stat(dst); err == nil {
		m.root = dst
		return nil
	}
	if _, err := m.step(ctx, "ca", "root", dst, "--ca-url", m.opt.CAURL, "--fingerprint", m.opt.Fingerprint, "--force"); err != nil {
		return fmt.Errorf("download root certificate: %w", err)
	}
	m.root = dst
	return nil
}

func (m *Manager) issue(ctx context.Context) error {
	args := []string{"ca", "certificate", m.opt.CommonName, m.certFile + ".new", m.keyFile + ".new",
		"--ca-url", m.opt.CAURL, "--root", m.root,
		"--provisioner", m.opt.Provisioner,
		"--provisioner-password-file", m.opt.ProvisionerPasswordFile,
		"--kty", "EC", "--curve", "P-256", "--force"}
	for _, san := range m.names() {
		args = append(args, "--san", san)
	}
	if m.opt.NotAfter != "" {
		args = append(args, "--not-after", m.opt.NotAfter)
	}
	if out, err := m.step(ctx, args...); err != nil {
		m.opt.OnEvent("tls.error", false, map[string]string{"action": "issue", "error": trim(out, err)})
		return fmt.Errorf("issue certificate: %s", trim(out, err))
	}
	if err := m.install(); err != nil {
		return err
	}
	leaf := m.Leaf()
	m.opt.OnEvent("tls.issue", true, map[string]string{"cn": leaf.Subject.CommonName, "serial": leaf.SerialNumber.String(), "not_after": leaf.NotAfter.Format(time.RFC3339)})
	return nil
}

func (m *Manager) renew(ctx context.Context) error {
	// Work on copies so that a failed renewal never clobbers the current pair.
	for _, f := range []string{m.certFile, m.keyFile} {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(f+".new", b, 0o600); err != nil {
			return err
		}
	}
	out, err := m.step(ctx, "ca", "renew", m.certFile+".new", m.keyFile+".new",
		"--ca-url", m.opt.CAURL, "--root", m.root, "--force")
	if err != nil {
		m.opt.OnEvent("tls.error", false, map[string]string{"action": "renew", "error": trim(out, err)})
		return fmt.Errorf("%s", trim(out, err))
	}
	if err := m.install(); err != nil {
		return err
	}
	leaf := m.Leaf()
	m.opt.OnEvent("tls.renew", true, map[string]string{"serial": leaf.SerialNumber.String(), "not_after": leaf.NotAfter.Format(time.RFC3339)})
	return nil
}

// install validates the freshly written pair, moves it into place and loads it.
func (m *Manager) install() error {
	if _, err := tls.LoadX509KeyPair(m.certFile+".new", m.keyFile+".new"); err != nil {
		return fmt.Errorf("new certificate is invalid: %w", err)
	}
	if err := os.Rename(m.keyFile+".new", m.keyFile); err != nil {
		return err
	}
	if err := os.Rename(m.certFile+".new", m.certFile); err != nil {
		return err
	}
	_ = os.Chmod(m.keyFile, 0o600)
	_, err := m.load()
	return err
}

func (m *Manager) load() (*x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	m.mu.Lock()
	m.cert, m.leaf = &pair, leaf
	m.mu.Unlock()
	return leaf, nil
}

func (m *Manager) names() []string {
	names := []string{m.opt.CommonName}
	for _, s := range m.opt.SANs {
		if s != m.opt.CommonName {
			names = append(names, s)
		}
	}
	return names
}

func (m *Manager) matchesNames(leaf *x509.Certificate) bool {
	have := map[string]bool{}
	for _, d := range leaf.DNSNames {
		have[d] = true
	}
	for _, ip := range leaf.IPAddresses {
		have[ip.String()] = true
	}
	for _, n := range m.names() {
		if !have[n] {
			return false
		}
	}
	return true
}

// needsRenewal reports whether two thirds of the lifetime have passed.
func needsRenewal(leaf *x509.Certificate, now time.Time) bool {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return now.After(leaf.NotBefore.Add(life * 2 / 3))
}

func (m *Manager) step(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, m.opt.StepBinary, args...)
	cmd.Env = append(os.Environ(), "STEPPATH="+filepath.Join(m.opt.Dir, "step"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func trim(out string, err error) string {
	s := strings.TrimSpace(out)
	if s == "" {
		return err.Error()
	}
	if len(s) > 500 {
		s = s[len(s)-500:]
	}
	return s
}
