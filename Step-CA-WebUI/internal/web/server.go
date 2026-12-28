// Package web serves the HTTPS user interface.
package web

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/audit"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/ca"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/certs"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/requests"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/users"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/version"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const sessionCookie = "__Host-webui_session"

// CAInfo is shown in the page footer.
type CAInfo struct {
	URL string
	// WebUICert returns a short description of the UI's own certificate.
	WebUICert func() string
}

// CAWriter performs operations that change the CA (see package ca).
type CAWriter interface {
	Revoke(ctx context.Context, serial string, reasonCode int, reason string) error
	Sign(ctx context.Context, csrPEM []byte, notAfter string) ([]byte, *x509.Certificate, error)
}

// Options configure the server.
type Options struct {
	Users                   *users.Store
	Audit                   *audit.Logger
	Certs                   *certs.Cache
	Requests                *requests.Store
	CA                      CAWriter
	RequireSeparateApprover bool
	MaxValidity             time.Duration
	// CACerts returns the CA root and intermediate certificates, published
	// without login on /ca.
	CACerts func() (root *x509.Certificate, intermediates []*x509.Certificate, err error)
	Info    CAInfo
	// Settings enables the CA settings pages (admin API).
	Settings    SettingsOptions
	SessionIdle time.Duration
	SessionMax  time.Duration
	MaxFailures int
	Window      time.Duration
	Lockout     time.Duration
}

// Server is the HTTP handler.
type Server struct {
	opt      Options
	sessions *sessionStore
	limiter  *limiter
	tmpl     map[string]*template.Template
	mux      *http.ServeMux
}

// New builds the server.
func New(opt Options) (*Server, error) {
	s := &Server{
		opt:      opt,
		sessions: newSessionStore(opt.SessionIdle, opt.SessionMax),
		limiter:  newLimiter(opt.MaxFailures, opt.Window, opt.Lockout),
		tmpl:     map[string]*template.Template{},
		mux:      http.NewServeMux(),
	}
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"join":    strings.Join,
		"list":    func(v ...string) []string { return v },
		"isTrue":  func(b *bool) bool { return b != nil && *b },
		"reasons": func() any { return ca.ReasonCodes },
	}
	for _, page := range []string{"login", "certs", "cert", "account", "audit", "error", "ca", "requests", "settings_provisioners", "settings_provisioner", "settings_admins", "settings_policy", "settings_config", "request", "request_new"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+page+".html")
		if err != nil {
			return nil, err
		}
		s.tmpl[page] = t
	}
	static, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("GET /ca", s.caPage)
	s.mux.HandleFunc("GET /ca/{file}", s.caDownload)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("POST /logout", s.auth(s.logout))
	s.mux.HandleFunc("GET /{$}", s.auth(func(w http.ResponseWriter, r *http.Request, _ *Session) {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
	}))
	s.mux.HandleFunc("GET /certs", s.auth(s.certList))
	s.mux.HandleFunc("GET /certs/{serial}", s.auth(s.certDetail))
	s.mux.HandleFunc("GET /certs/{serial}/pem", s.auth(s.certPEM))
	s.mux.HandleFunc("GET /account", s.auth(s.accountPage))
	s.mux.HandleFunc("POST /account/password", s.auth(s.changePassword))
	s.mux.HandleFunc("GET /audit", s.admin(s.auditPage))
	s.registerSettings()
	s.mux.HandleFunc("POST /certs/{serial}/revoke", s.admin(s.revokeCert))
	s.mux.HandleFunc("GET /requests", s.auth(s.requestList))
	s.mux.HandleFunc("GET /requests/new", s.auth(s.requestNewPage))
	s.mux.HandleFunc("POST /requests", s.auth(s.requestSubmit))
	s.mux.HandleFunc("GET /requests/{id}", s.auth(s.requestDetail))
	s.mux.HandleFunc("GET /requests/{id}/cert", s.auth(s.requestCert))
	s.mux.HandleFunc("POST /requests/{id}/approve", s.admin(s.requestApprove))
	s.mux.HandleFunc("POST /requests/{id}/reject", s.admin(s.requestReject))
	s.mux.HandleFunc("POST /requests/{id}/renew", s.auth(s.requestRenew))
	go func() {
		for range time.Tick(time.Minute) {
			s.sessions.gc()
		}
	}()
	return s, nil
}

// ServeHTTP adds security headers and enforces same-origin POSTs.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost && !sameOrigin(r) {
		s.opt.Audit.Log(audit.CSRFReject, "", clientIP(r), false, map[string]string{"path": r.URL.Path, "origin": r.Header.Get("Origin")})
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// sameOrigin requires the Origin (or, failing that, Referer) header of a POST
// to match the requested host.
func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return false
	}
	u, err := url.Parse(src)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && strings.EqualFold(u.Host, r.Host)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type handler func(http.ResponseWriter, *http.Request, *Session)

// auth requires a valid session; POSTs must also carry its CSRF token.
func (s *Server) auth(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(sessionCookie)
		var id string
		if c != nil {
			id = c.Value
		}
		sess, expired := s.sessions.get(id)
		if expired {
			s.opt.Audit.Log(audit.SessionExpired, sess.User, clientIP(r), true, nil)
		}
		if sess == nil || expired {
			clearCookie(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u, err := s.opt.Users.Get(sess.User)
		if err != nil { // account deleted
			s.sessions.destroy(id)
			clearCookie(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		view := *sess
		view.Role = u.Role
		sess = &view
		if r.Method == http.MethodPost {
			tok := r.PostFormValue("csrf")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) != 1 {
				s.opt.Audit.Log(audit.CSRFReject, sess.User, clientIP(r), false, map[string]string{"path": r.URL.Path})
				http.Error(w, "invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		next(w, r, sess)
	}
}

func setCookie(w http.ResponseWriter, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: int(maxAge.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// admin is auth plus the admin role.
func (s *Server) admin(next handler) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, sess *Session) {
		if sess.Role != users.RoleAdmin {
			s.opt.Audit.Log(audit.AccessDenied, sess.User, clientIP(r), false, map[string]string{"path": r.URL.Path})
			s.render(w, http.StatusForbidden, "error", pageData{Title: "Forbidden", Session: sess, Error: "This needs an administrator account."})
			return
		}
		next(w, r, sess)
	})
}

type pageData struct {
	Title    string
	Session  *Session
	Pending  int
	Settings bool
	CA       CAInfo
	WebCert  string
	Version  string // only set for signed-in users
	Error    string
	Notice   string
	Data     any
}

func (s *Server) render(w http.ResponseWriter, status int, page string, d pageData) {
	d.CA = s.opt.Info
	if s.opt.Info.WebUICert != nil {
		d.WebCert = s.opt.Info.WebUICert()
	}
	if d.Session != nil {
		d.Version = version.String()
	}
	d.Settings = s.opt.Settings.Admin != nil
	if d.Session != nil && d.Session.Role == users.RoleAdmin && s.opt.Requests != nil {
		d.Pending = s.opt.Requests.PendingCount()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl[page].Execute(w, d); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(sessionCookie)
	if c != nil {
		if sess, exp := s.sessions.get(c.Value); sess != nil && !exp {
			http.Redirect(w, r, "/certs", http.StatusSeeOther)
			return
		}
	}
	s.render(w, http.StatusOK, "login", pageData{Title: "Sign in"})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	user := strings.TrimSpace(r.PostFormValue("username"))
	pass := r.PostFormValue("password")
	ip := clientIP(r)
	keys := []string{"user:" + strings.ToLower(user), "ip:" + ip}

	if until, locked := s.limiter.lockedUntil(keys...); locked {
		s.opt.Audit.Log(audit.LoginLocked, user, ip, false, map[string]string{"until": until.UTC().Format(time.RFC3339)})
		s.render(w, http.StatusTooManyRequests, "login", pageData{Title: "Sign in",
			Error: "Too many failed attempts. Try again later."})
		return
	}
	if err := s.opt.Users.Authenticate(user, pass); err != nil {
		details := map[string]string{"reason": "bad credentials"}
		if s.limiter.fail(keys...) {
			details["lockout"] = s.opt.Lockout.String()
		}
		s.opt.Audit.Log(audit.LoginFailure, user, ip, false, details)
		s.render(w, http.StatusUnauthorized, "login", pageData{Title: "Sign in", Error: "Invalid username or password."})
		return
	}
	s.limiter.succeed(keys...)
	// Fresh session id on every login (prevents session fixation).
	if c, _ := r.Cookie(sessionCookie); c != nil {
		s.sessions.destroy(c.Value)
	}
	id, _ := s.sessions.create(user, ip)
	setCookie(w, id, s.opt.SessionMax)
	s.opt.Audit.Log(audit.LoginSuccess, user, ip, true, nil)
	http.Redirect(w, r, "/certs", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *Session) {
	if c, _ := r.Cookie(sessionCookie); c != nil {
		s.sessions.destroy(c.Value)
	}
	clearCookie(w)
	s.opt.Audit.Log(audit.Logout, sess.User, clientIP(r), true, nil)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type certListData struct {
	Certs     []*certs.Cert
	Total     int
	Query     string
	Status    string
	LoadedAt  time.Time
	Counts    map[string]int
	LoadError string
}

func (s *Server) certList(w http.ResponseWriter, r *http.Request, sess *Session) {
	q := r.URL.Query()
	all, at, err := s.opt.Certs.Get(q.Get("refresh") == "1")
	d := certListData{Query: q.Get("q"), Status: q.Get("status"), LoadedAt: at, Total: len(all),
		Counts: map[string]int{}}
	if d.Status == "" {
		d.Status = "all"
	}
	if err != nil {
		log.Printf("load certificates: %v", err)
		d.LoadError = "Could not read the step-ca database: " + err.Error()
	}
	for _, c := range all {
		d.Counts[c.Status]++
	}
	d.Certs = certs.Filter(all, d.Query, d.Status)
	s.render(w, http.StatusOK, "certs", pageData{Title: "Certificates", Session: sess, Data: d})
}

func (s *Server) findCert(w http.ResponseWriter, r *http.Request, sess *Session) *certs.Cert {
	c, err := s.opt.Certs.Find(r.PathValue("serial"))
	if c == nil {
		msg := "Certificate not found."
		if err != nil {
			msg = "Could not read the step-ca database."
		}
		s.render(w, http.StatusNotFound, "error", pageData{Title: "Not found", Session: sess, Error: msg})
	}
	return c
}

func (s *Server) certDetail(w http.ResponseWriter, r *http.Request, sess *Session) {
	if c := s.findCert(w, r, sess); c != nil {
		d := certDetailData{Cert: c}
		if s.opt.Requests != nil {
			for _, rq := range s.opt.Requests.List("") {
				if rq.CertSerial == c.Serial {
					d.Request = rq
					break
				}
			}
		}
		notice := map[string]string{"revoked": "Certificate revoked."}[r.URL.Query().Get("ok")]
		s.render(w, http.StatusOK, "cert", pageData{Title: c.CommonName, Session: sess, Data: d, Notice: notice})
	}
}

func (s *Server) certPEM(w http.ResponseWriter, r *http.Request, sess *Session) {
	c := s.findCert(w, r, sess)
	if c == nil {
		return
	}
	s.opt.Audit.Log(audit.CertDownload, sess.User, clientIP(r), true, map[string]string{"serial": c.Serial, "cn": c.CommonName})
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.crt"`, c.Serial))
	w.Write(c.PEM)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.render(w, http.StatusOK, "account", pageData{Title: "Account", Session: sess,
		Notice: map[string]string{"changed": "Password changed. Other sessions were signed out."}[r.URL.Query().Get("ok")]})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, sess *Session) {
	ip := clientIP(r)
	cur, next, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	fail := func(reason, msg string) {
		s.opt.Audit.Log(audit.PasswordFail, sess.User, ip, false, map[string]string{"reason": reason})
		s.render(w, http.StatusBadRequest, "account", pageData{Title: "Account", Session: sess, Error: msg})
	}
	if err := s.opt.Users.Authenticate(sess.User, cur); err != nil {
		key := "user:" + strings.ToLower(sess.User)
		s.limiter.fail(key)
		fail("wrong current password", "Current password is incorrect.")
		return
	}
	if next != confirm {
		fail("confirmation mismatch", "The new passwords do not match.")
		return
	}
	if err := users.ValidatePassword(next); err != nil {
		fail("policy", "New password "+strings.TrimPrefix(err.Error(), "password ")+".")
		return
	}
	hash, err := users.HashPassword(next)
	if err == nil {
		err = s.opt.Users.SetPasswordHash(sess.User, hash)
	}
	if err != nil {
		log.Printf("change password: %v", err)
		fail("store error", "Could not save the new password.")
		return
	}
	c, _ := r.Cookie(sessionCookie)
	s.sessions.destroyUser(sess.User, c.Value)
	s.opt.Audit.Log(audit.PasswordChange, sess.User, ip, true, nil)
	http.Redirect(w, r, "/account?ok=changed", http.StatusSeeOther)
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	entries, err := s.opt.Audit.Recent(500)
	d := pageData{Title: "Audit log", Session: sess, Data: entries}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		d.Error = "Could not read the audit log."
	}
	s.render(w, http.StatusOK, "audit", d)
}
