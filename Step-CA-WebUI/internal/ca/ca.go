// Package ca performs write operations on step-ca (signing CSRs and revoking
// certificates) through the `step` CLI, authenticated with the configured
// JWK provisioner.
package ca

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ReasonCodes are the RFC 5280 revocation reasons offered in the UI.
var ReasonCodes = []struct {
	Code  int
	Label string
}{
	{0, "Unspecified"},
	{1, "Key compromise"},
	{3, "Affiliation changed"},
	{4, "Superseded"},
	{5, "Cessation of operation"},
	{6, "Certificate hold"},
	{9, "Privilege withdrawn"},
}

// ValidReasonCode reports whether code is one of ReasonCodes.
func ValidReasonCode(code int) bool {
	for _, r := range ReasonCodes {
		if r.Code == code {
			return true
		}
	}
	return false
}

// Client runs `step` against one CA.
type Client struct {
	StepBinary   string
	CAURL        string
	Root         func() string // path of the root certificate
	Provisioner  string
	PasswordFile string
	StepPath     string
	Timeout      time.Duration
}

// Revoke revokes the certificate with the given decimal serial.
func (c *Client) Revoke(ctx context.Context, serial string, reasonCode int, reason string) error {
	if serial == "" || strings.Trim(serial, "0123456789") != "" {
		return errors.New("invalid serial number")
	}
	if !ValidReasonCode(reasonCode) {
		return errors.New("invalid reason code")
	}
	tok, err := c.run(ctx, "ca", "token", serial, "--revoke",
		"--provisioner", c.Provisioner, "--password-file", c.PasswordFile,
		"--ca-url", c.CAURL, "--root", c.Root())
	if err != nil {
		return fmt.Errorf("create revocation token: %w", err)
	}
	args := []string{"ca", "revoke", "--token", strings.TrimSpace(tok),
		"--ca-url", c.CAURL, "--root", c.Root(), "--reasonCode", fmt.Sprint(reasonCode)}
	if reason = strings.TrimSpace(reason); reason != "" {
		args = append(args, "--reason", reason)
	}
	// Flags must precede the positional serial.
	args = append(args, serial)
	if _, err := c.run(ctx, args...); err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	return nil
}

// Sign submits a PEM CSR to the CA and returns the issued certificate chain
// (PEM) and the parsed leaf. notAfter is optional (e.g. "720h").
func (c *Client) Sign(ctx context.Context, csrPEM []byte, notAfter string) ([]byte, *x509.Certificate, error) {
	dir, err := os.MkdirTemp("", "sign-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	csrFile, crtFile := filepath.Join(dir, "req.csr"), filepath.Join(dir, "out.crt")
	if err := os.WriteFile(csrFile, csrPEM, 0o600); err != nil {
		return nil, nil, err
	}
	args := []string{"ca", "sign", csrFile, crtFile,
		"--provisioner", c.Provisioner, "--provisioner-password-file", c.PasswordFile,
		"--ca-url", c.CAURL, "--root", c.Root(), "--force"}
	if notAfter != "" {
		args = append(args, "--not-after", notAfter)
	}
	if _, err := c.run(ctx, args...); err != nil {
		return nil, nil, err
	}
	chain, err := os.ReadFile(crtFile)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(chain)
	if block == nil {
		return nil, nil, errors.New("CA returned no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return chain, leaf, nil
}

func (c *Client) run(ctx context.Context, args ...string) (string, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, c.StepBinary, args...)
	cmd.Env = append(os.Environ(), "STEPPATH="+c.StepPath)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", errors.New(cleanStepError(stderr.String(), err))
	}
	return stdout.String(), nil
}

// cleanStepError keeps the CA's message and drops colour codes and hints.
func cleanStepError(s string, err error) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(stripANSI(l))
		if l == "" || strings.HasPrefix(l, "Re-run with STEPDEBUG") || strings.HasPrefix(l, "✔") {
			continue
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return err.Error()
	}
	msg := strings.Join(lines, " ")
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return msg
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < '@' || s[j] > '~') {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
