package web

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log"
	"net/http"
	"strings"
	"time"
)

// caCertView describes one CA certificate on the public /ca page.
type caCertView struct {
	Label     string
	Slug      string // root, intermediate
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	SHA256    string // lowercase hex, as `step certificate fingerprint` prints it
	SHA256Col string // colon-separated upper case, as browsers show it
}

func fingerprint(c *x509.Certificate) (plain, colons string) {
	sum := sha256.Sum256(c.Raw)
	plain = hex.EncodeToString(sum[:])
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return plain, strings.Join(parts, ":")
}

func viewOf(label, slug string, c *x509.Certificate) caCertView {
	p, col := fingerprint(c)
	return caCertView{Label: label, Slug: slug, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: p, SHA256Col: col}
}

// currentSession returns the logged-in session, if any, without redirecting.
func (s *Server) currentSession(r *http.Request) *Session {
	c, _ := r.Cookie(sessionCookie)
	if c == nil {
		return nil
	}
	sess, expired := s.sessions.get(c.Value)
	if sess == nil || expired {
		return nil
	}
	u, err := s.opt.Users.Get(sess.User)
	if err != nil {
		return nil
	}
	v := *sess
	v.Role = u.Role
	return &v
}

type caPageData struct {
	Certs []caCertView
	CAURL string
}

// caPage is public: anyone may fetch the CA certificates to trust them.
func (s *Server) caPage(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	root, inters, err := s.opt.CACerts()
	if err != nil {
		log.Printf("ca certificates: %v", err)
		s.render(w, http.StatusServiceUnavailable, "error", pageData{Title: "CA certificates", Session: sess, Error: "The CA certificates are not available right now."})
		return
	}
	d := caPageData{CAURL: s.opt.Info.URL, Certs: []caCertView{viewOf("Root CA", "root", root)}}
	if len(inters) > 0 {
		d.Certs = append(d.Certs, viewOf("Intermediate CA", "intermediate", inters[0]))
	}
	s.render(w, http.StatusOK, "ca", pageData{Title: "CA certificates", Session: sess, Data: d})
}

// caDownload serves root.{crt,pem,der}, intermediate.{crt,pem,der} and chain.pem.
func (s *Server) caDownload(w http.ResponseWriter, r *http.Request) {
	name, ext, ok := strings.Cut(r.PathValue("file"), ".")
	if !ok {
		http.NotFound(w, r)
		return
	}
	root, inters, err := s.opt.CACerts()
	if err != nil {
		log.Printf("ca certificates: %v", err)
		http.Error(w, "CA certificates unavailable", http.StatusServiceUnavailable)
		return
	}
	var certsOut []*x509.Certificate
	switch {
	case name == "root":
		certsOut = []*x509.Certificate{root}
	case name == "intermediate" && len(inters) > 0:
		certsOut = inters[:1]
	case name == "chain" && ext == "pem": // intermediates followed by the root
		certsOut = append(append([]*x509.Certificate{}, inters...), root)
	}
	if certsOut == nil {
		http.NotFound(w, r)
		return
	}
	var body []byte
	switch ext {
	case "pem", "crt":
		for _, c := range certsOut {
			body = append(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
	case "der", "cer":
		if len(certsOut) != 1 {
			http.NotFound(w, r)
			return
		}
		body = certsOut[0].Raw
		w.Header().Set("Content-Type", "application/pkix-cert")
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`_ca.`+ext+`"`)
	w.Write(body)
}
