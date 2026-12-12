// Package requests keeps certificate requests (CSRs) that wait for an
// administrator's approval before they are sent to step-ca.
package requests

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Request states.
const (
	Pending  = "pending"
	Issuing  = "issuing" // approved, being signed right now
	Approved = "approved"
	Rejected = "rejected"
)

// Kinds of request.
const (
	KindNew     = "new"
	KindRenewal = "renewal"
)

// MaxCSRSize bounds the accepted PEM input.
const MaxCSRSize = 16 << 10

var (
	ErrNotFound   = errors.New("request not found")
	ErrNotPending = errors.New("request is no longer pending")
)

// Request is one certificate request.
type Request struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	RenewsID  string    `json:"renews_id,omitempty"` // request whose certificate this renews
	Requester string    `json:"requester"`
	CreatedAt time.Time `json:"created_at"`
	Comment   string    `json:"comment,omitempty"`
	NotAfter  string    `json:"not_after,omitempty"` // requested validity, e.g. "720h"
	// RevokePrevious asks to revoke the renewed certificate (reason: superseded)
	// once the new one is issued.
	RevokePrevious bool `json:"revoke_previous,omitempty"`

	CSR        string   `json:"csr"`
	CommonName string   `json:"common_name"`
	SANs       []string `json:"sans"`
	KeyAlg     string   `json:"key_algorithm"`

	Status       string    `json:"status"`
	DecidedBy    string    `json:"decided_by,omitempty"`
	DecidedAt    time.Time `json:"decided_at,omitempty"`
	DecisionNote string    `json:"decision_note,omitempty"`
	LastError    string    `json:"last_error,omitempty"`

	CertSerial   string    `json:"cert_serial,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitempty"`
	CertPEM      string    `json:"cert_pem,omitempty"`
}

// ParseCSR validates a PEM CSR (signature included) and describes it.
func ParseCSR(pemData string) (*x509.CertificateRequest, error) {
	if len(pemData) > MaxCSRSize {
		return nil, errors.New("CSR is too large")
	}
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemData)))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("paste a PEM certificate request (-----BEGIN CERTIFICATE REQUEST-----)")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature is invalid: %w", err)
	}
	if csr.Subject.CommonName == "" && len(sans(csr)) == 0 {
		return nil, errors.New("CSR has neither a common name nor subject alternative names")
	}
	return csr, nil
}

func sans(csr *x509.CertificateRequest) []string {
	out := append([]string{}, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		out = append(out, ip.String())
	}
	out = append(out, csr.EmailAddresses...)
	for _, u := range csr.URIs {
		out = append(out, u.String())
	}
	return out
}

func keyAlg(csr *x509.CertificateRequest) string {
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return csr.PublicKeyAlgorithm.String()
}

// ValidateNotAfter accepts "" or a Go duration between 5m and max.
func ValidateNotAfter(s string, max time.Duration) error {
	if s == "" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return errors.New("validity must be a duration such as 24h or 720h")
	}
	if d < 5*time.Minute || (max > 0 && d > max) {
		return fmt.Errorf("validity must be between 5m and %s", max)
	}
	return nil
}

// Store is a JSON-file backed request store.
type Store struct {
	path string
	mu   sync.Mutex
	reqs map[string]*Request
}

// Open loads the store.
func Open(path string) (*Store, error) {
	s := &Store{path: path, reqs: map[string]*Request{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Request
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, r := range list {
		// A crash while signing leaves "issuing": put it back in the queue.
		if r.Status == Issuing {
			r.Status = Pending
			r.LastError = "interrupted while signing; approve again"
		}
		s.reqs[r.ID] = r
	}
	return s, nil
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Submit validates and queues a new request.
func (s *Store) Submit(requester, csrPEM, notAfter, comment string) (*Request, error) {
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	r := &Request{
		ID: newID(), Kind: KindNew, Requester: requester, CreatedAt: time.Now().UTC(),
		Comment: trimTo(comment, 500), NotAfter: notAfter,
		CSR: strings.TrimSpace(csrPEM) + "\n", CommonName: csr.Subject.CommonName, SANs: sans(csr), KeyAlg: keyAlg(csr),
		Status: Pending,
	}
	return r, s.add(r)
}

// SubmitRenewal queues a renewal of an approved request: the same CSR is
// signed again with a fresh validity period.
func (s *Store) SubmitRenewal(requester, prevID, notAfter, comment string, revokePrevious bool) (*Request, error) {
	prev, err := s.Get(prevID)
	if err != nil {
		return nil, err
	}
	if prev.Status != Approved {
		return nil, errors.New("only issued certificates can be renewed")
	}
	if notAfter == "" {
		notAfter = prev.NotAfter
	}
	r := &Request{
		ID: newID(), Kind: KindRenewal, RenewsID: prev.ID, Requester: requester, CreatedAt: time.Now().UTC(),
		Comment: trimTo(comment, 500), NotAfter: notAfter, RevokePrevious: revokePrevious,
		CSR: prev.CSR, CommonName: prev.CommonName, SANs: prev.SANs, KeyAlg: prev.KeyAlg,
		Status: Pending,
	}
	return r, s.add(r)
}

func (s *Store) add(r *Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs[r.ID] = r
	return s.saveLocked()
}

// Get returns a copy of the request.
func (s *Store) Get(id string) (*Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := *r
	return &c, nil
}

// List returns copies, pending first, newest first; requester "" means all.
func (s *Store) List(requester string) []*Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Request
	for _, r := range s.reqs {
		if requester == "" || r.Requester == requester {
			c := *r
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		pi, pj := out[i].Status == Pending, out[j].Status == Pending
		if pi != pj {
			return pi
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// PendingCount returns the number of requests awaiting a decision.
func (s *Store) PendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.reqs {
		if r.Status == Pending {
			n++
		}
	}
	return n
}

// BeginApproval atomically moves a pending request to "issuing" so two
// administrators cannot sign it twice.
func (s *Store) BeginApproval(id, approver string) (*Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return nil, ErrNotFound
	}
	if r.Status != Pending {
		return nil, ErrNotPending
	}
	r.Status, r.DecidedBy, r.LastError = Issuing, approver, ""
	if err := s.saveLocked(); err != nil {
		r.Status = Pending
		return nil, err
	}
	c := *r
	return &c, nil
}

// FinishApproval records the issued certificate.
func (s *Store) FinishApproval(id, note string, certPEM []byte, serial string, notAfter time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return ErrNotFound
	}
	r.Status, r.DecidedAt, r.DecisionNote = Approved, time.Now().UTC(), trimTo(note, 500)
	r.CertPEM, r.CertSerial, r.CertNotAfter = string(certPEM), serial, notAfter
	return s.saveLocked()
}

// FailApproval returns a request to the queue after a signing error.
func (s *Store) FailApproval(id, msg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return ErrNotFound
	}
	r.Status, r.DecidedBy, r.LastError = Pending, "", trimTo(msg, 500)
	return s.saveLocked()
}

// Reject closes a pending request.
func (s *Store) Reject(id, by, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reqs[id]
	if !ok {
		return ErrNotFound
	}
	if r.Status != Pending {
		return ErrNotPending
	}
	r.Status, r.DecidedBy, r.DecidedAt, r.DecisionNote = Rejected, by, time.Now().UTC(), trimTo(note, 500)
	return s.saveLocked()
}

func trimTo(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

func (s *Store) saveLocked() error {
	list := make([]*Request, 0, len(s.reqs))
	for _, r := range s.reqs {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".requests-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
