// Package certs reads the certificates issued by step-ca straight from the
// CA's own database, read only.
package certs

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
)

// step-ca bucket names (github.com/smallstep/certificates/db).
var (
	bucketCerts     = []byte("x509_certs")
	bucketCertsData = []byte("x509_certs_data")
	bucketRevoked   = []byte("revoked_x509_certs")
)

// Status of a certificate.
const (
	StatusValid   = "valid"
	StatusExpired = "expired"
	StatusRevoked = "revoked"
)

// Cert is the view model of one issued certificate.
type Cert struct {
	Serial          string // decimal, as step-ca stores it
	SerialHex       string
	CommonName      string
	Subject         string
	Issuer          string
	SANs            []string
	NotBefore       time.Time
	NotAfter        time.Time
	KeyAlgorithm    string
	Provisioner     string
	ProvisionerType string
	Status          string
	RevokedAt       time.Time
	RevokedReason   string
	PEM             []byte
}

// TimeLeft describes the remaining validity, e.g. "23h left" or "12 days left".
func (c *Cert) TimeLeft() string {
	d := time.Until(c.NotAfter)
	switch {
	case d <= 0:
		return "expired"
	case d < time.Hour:
		return fmt.Sprintf("%dm left", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh left", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days left", int(d.Hours()/24))
	}
}

// Entry is a raw key/value pair of a bucket.
type Entry struct{ Key, Value []byte }

// Reader lists the raw content of a step-ca bucket. Implementations must not
// modify the CA database. A missing bucket returns no entries and no error.
type Reader interface {
	ReadBuckets(buckets ...[]byte) (map[string][]Entry, error)
}

type certData struct {
	Provisioner *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"provisioner"`
}

type revokedInfo struct {
	Serial    string    `json:"Serial"`
	Reason    string    `json:"Reason"`
	RevokedAt time.Time `json:"RevokedAt"`
}

// Load reads and decodes every issued X.509 certificate.
func Load(r Reader, now time.Time) ([]*Cert, error) {
	data, err := r.ReadBuckets(bucketCerts, bucketCertsData, bucketRevoked)
	if err != nil {
		return nil, err
	}
	meta := map[string]certData{}
	for _, e := range data[string(bucketCertsData)] {
		var d certData
		if json.Unmarshal(e.Value, &d) == nil {
			meta[string(e.Key)] = d
		}
	}
	revoked := map[string]revokedInfo{}
	for _, e := range data[string(bucketRevoked)] {
		var ri revokedInfo
		_ = json.Unmarshal(e.Value, &ri)
		revoked[string(e.Key)] = ri
	}
	var out []*Cert
	for _, e := range data[string(bucketCerts)] {
		x, err := x509.ParseCertificate(e.Value)
		if err != nil {
			continue // skip undecodable entries rather than failing the page
		}
		c := fromX509(x, now)
		c.Serial = string(e.Key)
		if d, ok := meta[c.Serial]; ok && d.Provisioner != nil {
			c.Provisioner, c.ProvisionerType = d.Provisioner.Name, d.Provisioner.Type
		}
		if ri, ok := revoked[c.Serial]; ok {
			c.Status, c.RevokedAt, c.RevokedReason = StatusRevoked, ri.RevokedAt, ri.Reason
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotBefore.After(out[j].NotBefore) })
	return out, nil
}

func fromX509(x *x509.Certificate, now time.Time) *Cert {
	c := &Cert{
		Serial:       x.SerialNumber.String(),
		SerialHex:    formatHex(x.SerialNumber),
		CommonName:   x.Subject.CommonName,
		Subject:      x.Subject.String(),
		Issuer:       x.Issuer.CommonName,
		NotBefore:    x.NotBefore,
		NotAfter:     x.NotAfter,
		KeyAlgorithm: keyAlgorithm(x),
		Status:       StatusValid,
		PEM:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.Raw}),
	}
	c.SANs = append(c.SANs, x.DNSNames...)
	for _, ip := range x.IPAddresses {
		c.SANs = append(c.SANs, ip.String())
	}
	c.SANs = append(c.SANs, x.EmailAddresses...)
	for _, u := range x.URIs {
		c.SANs = append(c.SANs, u.String())
	}
	if now.After(x.NotAfter) {
		c.Status = StatusExpired
	}
	return c
}

func formatHex(n *big.Int) string {
	b := n.Bytes()
	parts := make([]string, len(b))
	for i := range b {
		parts[i] = hex.EncodeToString(b[i : i+1])
	}
	return strings.Join(parts, ":")
}

func keyAlgorithm(x *x509.Certificate) string {
	switch k := x.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return x.PublicKeyAlgorithm.String()
	}
}

// Filter selects certificates by free text and status ("" or "all" = any).
func Filter(all []*Cert, query, status string) []*Cert {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []*Cert
	for _, c := range all {
		if status != "" && status != "all" && c.Status != status {
			continue
		}
		if q != "" && !matches(c, q) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func matches(c *Cert, q string) bool {
	fields := append([]string{c.CommonName, c.Serial, c.SerialHex, c.Provisioner, c.Subject}, c.SANs...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// Cache memoises Load for a short TTL so that page views do not copy the
// database on every request.
type Cache struct {
	reader Reader
	ttl    time.Duration
	mu     sync.Mutex
	at     time.Time
	certs  []*Cert
	err    error
}

// NewCache wraps reader.
func NewCache(r Reader, ttl time.Duration) *Cache { return &Cache{reader: r, ttl: ttl} }

// Get returns the cached list, reloading it if older than the TTL or if
// refresh is true.
func (c *Cache) Get(refresh bool) ([]*Cert, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if refresh || c.at.IsZero() || time.Since(c.at) > c.ttl {
		certs, err := Load(c.reader, time.Now())
		c.at = time.Now()
		if err != nil {
			c.err = err
			return c.certs, c.at, err
		}
		c.certs, c.err = certs, nil
	}
	return c.certs, c.at, c.err
}

// Find returns the certificate with the given decimal serial.
func (c *Cache) Find(serial string) (*Cert, error) {
	all, _, err := c.Get(false)
	for _, x := range all {
		if x.Serial == serial {
			return x, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return nil, nil
}
