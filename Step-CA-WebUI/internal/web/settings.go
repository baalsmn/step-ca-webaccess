package web

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/audit"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/ca"
)

// CAAdmin manages CA settings through step-ca's admin API (see ca.Admin).
type CAAdmin interface {
	ListProvisioners(ctx context.Context) ([]*ca.Provisioner, error)
	GetProvisioner(ctx context.Context, name string) (*ca.Provisioner, error)
	AddProvisioner(ctx context.Context, s *ca.ProvisionerSpec) error
	UpdateProvisioner(ctx context.Context, s *ca.ProvisionerSpec) error
	RemoveProvisioner(ctx context.Context, name string) error
	ListAdmins(ctx context.Context) ([]ca.CAAdmin, error)
	AddAdmin(ctx context.Context, subject, provisioner string, super bool) error
	UpdateAdmin(ctx context.Context, subject, provisioner string, super bool) error
	RemoveAdmin(ctx context.Context, subject, provisioner string) error
	GetPolicy(ctx context.Context) (*ca.Policy, error)
	ChangePolicyNames(ctx context.Context, list, kind string, values []string, remove bool) error
	SetWildcards(ctx context.Context, allow bool) error
	RemovePolicy(ctx context.Context) error
}

// SettingsOptions configure the CA settings pages.
type SettingsOptions struct {
	Admin CAAdmin
	// Provisioners and the admin subject the web UI itself depends on; the UI
	// refuses to remove them so it cannot lock itself out.
	ProtectedProvisioners []string
	AdminSubject          string
	// ConfigPath is the read-only ca.json shown on the Configuration page.
	ConfigPath string
}

func (s *Server) registerSettings() {
	if s.opt.Settings.Admin == nil {
		return
	}
	m := s.mux
	m.HandleFunc("GET /settings", s.admin(func(w http.ResponseWriter, r *http.Request, _ *Session) {
		http.Redirect(w, r, "/settings/provisioners", http.StatusSeeOther)
	}))
	m.HandleFunc("GET /settings/provisioners", s.admin(s.provisionersPage))
	m.HandleFunc("GET /settings/provisioners/new", s.admin(s.provisionerNewPage))
	m.HandleFunc("POST /settings/provisioners", s.admin(s.provisionerCreate))
	m.HandleFunc("GET /settings/provisioners/{name}", s.admin(s.provisionerPage))
	m.HandleFunc("POST /settings/provisioners/{name}", s.admin(s.provisionerUpdate))
	m.HandleFunc("POST /settings/provisioners/{name}/remove", s.admin(s.provisionerRemove))
	m.HandleFunc("GET /settings/admins", s.admin(s.adminsPage))
	m.HandleFunc("POST /settings/admins", s.admin(s.adminAction))
	m.HandleFunc("GET /settings/policy", s.admin(s.policyPage))
	m.HandleFunc("POST /settings/policy", s.admin(s.policyAction))
	m.HandleFunc("GET /settings/config", s.admin(s.configPage))
}

func (s *Server) protectedProv(name string) bool {
	for _, p := range s.opt.Settings.ProtectedProvisioners {
		if p == name {
			return true
		}
	}
	return false
}

// settingsLog audits a CA settings change.
func (s *Server) settingsLog(r *http.Request, sess *Session, event string, err error, details map[string]string) {
	if details == nil {
		details = map[string]string{}
	}
	if err != nil {
		details["error"] = err.Error()
	}
	s.opt.Audit.Log(event, sess.User, clientIP(r), err == nil, details)
}

func caErrMsg(err error) string {
	if errors.Is(err, ca.ErrAdminDisabled) {
		return err.Error()
	}
	return "The CA refused the change: " + err.Error()
}

func lines(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ---- provisioners ----

type provListData struct {
	Provisioners []*ca.Provisioner
	Protected    map[string]bool
}

func (s *Server) provisionersPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.renderProvisioners(w, r, sess, http.StatusOK, "")
}

func (s *Server) renderProvisioners(w http.ResponseWriter, r *http.Request, sess *Session, status int, errMsg string) {
	ctx, cancel := s.caCtx(r)
	defer cancel()
	list, err := s.opt.Settings.Admin.ListProvisioners(ctx)
	if err != nil && errMsg == "" {
		errMsg = "Could not list provisioners: " + err.Error()
	}
	prot := map[string]bool{}
	for _, p := range s.opt.Settings.ProtectedProvisioners {
		prot[p] = true
	}
	notice := map[string]string{"removed": "Provisioner removed."}[r.URL.Query().Get("ok")]
	s.render(w, status, "settings_provisioners", pageData{Title: "Provisioners", Session: sess, Error: errMsg, Notice: notice,
		Data: provListData{Provisioners: list, Protected: prot}})
}

type provFormData struct {
	Type       string
	Types      []string
	Challenges []string
	Spec       *ca.ProvisionerSpec
	Prov       *ca.Provisioner // nil when creating
	Protected  bool
	Chosen     map[string]bool
}

func (s *Server) provisionerNewPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	t := strings.ToUpper(r.URL.Query().Get("type"))
	if !contains(ca.EditableTypes, t) {
		t = "JWK"
	}
	spec := &ca.ProvisionerSpec{Type: t}
	if t == "ACME" {
		spec.Challenges = []string{"http-01", "dns-01", "tls-alpn-01"}
	}
	s.renderProvForm(w, sess, http.StatusOK, provFormData{Type: t, Spec: spec}, "", "")
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) renderProvForm(w http.ResponseWriter, sess *Session, status int, d provFormData, errMsg, notice string) {
	d.Types, d.Challenges = ca.EditableTypes, ca.ACMEChallenges
	d.Chosen = map[string]bool{}
	if d.Spec != nil {
		for _, c := range d.Spec.Challenges {
			d.Chosen[c] = true
		}
	}
	title := "New provisioner"
	if d.Prov != nil {
		title = "Provisioner " + d.Prov.Name
	}
	s.render(w, status, "settings_provisioner", pageData{Title: title, Session: sess, Data: d, Error: errMsg, Notice: notice})
}

func specFromForm(r *http.Request, create bool) *ca.ProvisionerSpec {
	f := r.PostFormValue
	sp := &ca.ProvisionerSpec{
		Name: strings.TrimSpace(f("name")), Type: strings.ToUpper(f("type")),
		Password:     f("password"),
		ClientID:     strings.TrimSpace(f("client_id")),
		ClientSecret: f("client_secret"), ConfigEndpoint: strings.TrimSpace(f("configuration_endpoint")),
		Domains: lines(f("domains")), OIDCAdmins: lines(f("oidc_admins")), Groups: lines(f("groups")),
		X5CRootsPEM: f("x5c_roots"),
		X509Min:     strings.TrimSpace(f("x509_min")), X509Default: strings.TrimSpace(f("x509_default")), X509Max: strings.TrimSpace(f("x509_max")),
		X509Template: f("x509_template"),
	}
	_ = r.ParseForm()
	sp.Challenges = r.PostForm["challenge"]
	// Checkboxes: on create only send what is ticked; on update send the
	// state explicitly so unticking clears a flag.
	boolOf := func(name string) *bool {
		v := f(name) == "yes"
		if create && !v {
			return nil
		}
		return &v
	}
	sp.DisableRenewal = boolOf("disable_renewal")
	sp.AllowRenewalAfterExpiry = boolOf("allow_renewal_after_expiry")
	sp.ForceCN = boolOf("force_cn")
	return sp
}

func (s *Server) provisionerCreate(w http.ResponseWriter, r *http.Request, sess *Session) {
	sp := specFromForm(r, true)
	ctx, cancel := s.caCtx(r)
	defer cancel()
	err := s.opt.Settings.Admin.AddProvisioner(ctx, sp)
	s.settingsLog(r, sess, audit.CAProvisionerAdd, err, map[string]string{"name": sp.Name, "type": sp.Type})
	if err != nil {
		sp.Password, sp.ClientSecret = "", ""
		s.renderProvForm(w, sess, http.StatusBadRequest, provFormData{Type: sp.Type, Spec: sp}, caErrMsg(err), "")
		return
	}
	http.Redirect(w, r, "/settings/provisioners/"+url.PathEscape(sp.Name)+"?ok=created", http.StatusSeeOther)
}

func (s *Server) loadProv(w http.ResponseWriter, r *http.Request, sess *Session) *ca.Provisioner {
	ctx, cancel := s.caCtx(r)
	defer cancel()
	p, err := s.opt.Settings.Admin.GetProvisioner(ctx, r.PathValue("name"))
	if err != nil || p == nil {
		msg := "Provisioner not found."
		if err != nil {
			msg = "Could not read provisioners: " + err.Error()
		}
		s.render(w, http.StatusNotFound, "error", pageData{Title: "Not found", Session: sess, Error: msg})
		return nil
	}
	return p
}

func specFromProv(p *ca.Provisioner) *ca.ProvisionerSpec {
	sp := &ca.ProvisionerSpec{Name: p.Name, Type: p.Type, Challenges: p.Challenges, ClientID: p.ClientID,
		ConfigEndpoint: p.ConfigurationEndpoint, Domains: p.Domains, OIDCAdmins: p.Admins, Groups: p.Groups,
		X509Template: p.X509Template(), ForceCN: &p.ForceCN}
	if c := p.Claims; c != nil {
		sp.X509Min, sp.X509Default, sp.X509Max = c.MinTLSDur, c.DefaultTLSDur, c.MaxTLSDur
		sp.DisableRenewal, sp.AllowRenewalAfterExpiry = &c.DisableRenewal, &c.AllowRenewalAfterExpiry
	}
	return sp
}

var provNotices = map[string]string{"created": "Provisioner created.", "updated": "Provisioner updated."}

func (s *Server) provisionerPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	if p := s.loadProv(w, r, sess); p != nil {
		s.renderProvForm(w, sess, http.StatusOK, provFormData{Type: p.Type, Prov: p, Spec: specFromProv(p),
			Protected: s.protectedProv(p.Name)}, "", provNotices[r.URL.Query().Get("ok")])
	}
}

func (s *Server) provisionerUpdate(w http.ResponseWriter, r *http.Request, sess *Session) {
	p := s.loadProv(w, r, sess)
	if p == nil {
		return
	}
	sp := specFromForm(r, false)
	sp.Name, sp.Type = p.Name, p.Type
	// Only send the template when it changed (re-sending is harmless but noisy).
	if strings.TrimSpace(sp.X509Template) == strings.TrimSpace(p.X509Template()) {
		sp.X509Template = ""
	}
	if p.Type == "ACME" && len(sp.Challenges) == 0 {
		sp.Challenges = nil
	}
	ctx, cancel := s.caCtx(r)
	defer cancel()
	err := s.opt.Settings.Admin.UpdateProvisioner(ctx, sp)
	s.settingsLog(r, sess, audit.CAProvisionerUpdate, err, map[string]string{"name": p.Name, "type": p.Type})
	if err != nil {
		sp.ClientSecret = ""
		s.renderProvForm(w, sess, http.StatusBadRequest, provFormData{Type: p.Type, Prov: p, Spec: sp, Protected: s.protectedProv(p.Name)}, caErrMsg(err), "")
		return
	}
	http.Redirect(w, r, "/settings/provisioners/"+url.PathEscape(p.Name)+"?ok=updated", http.StatusSeeOther)
}

func (s *Server) provisionerRemove(w http.ResponseWriter, r *http.Request, sess *Session) {
	p := s.loadProv(w, r, sess)
	if p == nil {
		return
	}
	d := provFormData{Type: p.Type, Prov: p, Spec: specFromProv(p), Protected: s.protectedProv(p.Name)}
	switch {
	case d.Protected:
		s.renderProvForm(w, sess, http.StatusForbidden, d, "The web UI uses this provisioner, so it cannot be removed here.", "")
		return
	case r.PostFormValue("confirm") != p.Name:
		s.renderProvForm(w, sess, http.StatusBadRequest, d, "Type the provisioner's name to confirm removal.", "")
		return
	}
	ctx, cancel := s.caCtx(r)
	defer cancel()
	err := s.opt.Settings.Admin.RemoveProvisioner(ctx, p.Name)
	s.settingsLog(r, sess, audit.CAProvisionerRemove, err, map[string]string{"name": p.Name, "type": p.Type})
	if err != nil {
		s.renderProvForm(w, sess, http.StatusBadRequest, d, caErrMsg(err), "")
		return
	}
	http.Redirect(w, r, "/settings/provisioners?ok=removed", http.StatusSeeOther)
}

// ---- admins ----

type adminsData struct {
	Admins       []ca.CAAdmin
	Provisioners []*ca.Provisioner
	Self         string
}

func (s *Server) adminsPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.renderAdmins(w, r, sess, http.StatusOK, "", map[string]string{
		"added": "Admin added.", "updated": "Admin updated.", "removed": "Admin removed."}[r.URL.Query().Get("ok")])
}

func (s *Server) renderAdmins(w http.ResponseWriter, r *http.Request, sess *Session, status int, errMsg, notice string) {
	ctx, cancel := s.caCtx(r)
	defer cancel()
	d := adminsData{Self: s.opt.Settings.AdminSubject}
	var err error
	if d.Admins, err = s.opt.Settings.Admin.ListAdmins(ctx); err != nil && errMsg == "" {
		errMsg = caErrMsg(err)
	}
	d.Provisioners, _ = s.opt.Settings.Admin.ListProvisioners(ctx)
	s.render(w, status, "settings_admins", pageData{Title: "CA admins", Session: sess, Data: d, Error: errMsg, Notice: notice})
}

func (s *Server) adminAction(w http.ResponseWriter, r *http.Request, sess *Session) {
	f := r.PostFormValue
	subject, prov, super := strings.TrimSpace(f("subject")), strings.TrimSpace(f("provisioner")), f("super") == "yes"
	action := f("action")
	ctx, cancel := s.caCtx(r)
	defer cancel()
	details := map[string]string{"subject": subject, "provisioner": prov, "super": boolStr(super)}
	var err error
	var event, ok string
	switch action {
	case "add":
		event, ok = audit.CAAdminAdd, "added"
		err = s.opt.Settings.Admin.AddAdmin(ctx, subject, prov, super)
	case "update", "remove":
		if subject == s.opt.Settings.AdminSubject {
			s.renderAdmins(w, r, sess, http.StatusForbidden, "The web UI signs in to the CA as this admin, so it cannot be changed here.", "")
			return
		}
		if action == "update" {
			event, ok = audit.CAAdminUpdate, "updated"
			err = s.opt.Settings.Admin.UpdateAdmin(ctx, subject, prov, super)
		} else {
			event, ok = audit.CAAdminRemove, "removed"
			err = s.opt.Settings.Admin.RemoveAdmin(ctx, subject, prov)
		}
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	s.settingsLog(r, sess, event, err, details)
	if err != nil {
		s.renderAdmins(w, r, sess, http.StatusBadRequest, caErrMsg(err), "")
		return
	}
	http.Redirect(w, r, "/settings/admins?ok="+ok, http.StatusSeeOther)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ---- policy ----

type policyData struct {
	Policy *ca.Policy
	Types  []string
}

func (s *Server) policyPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.renderPolicy(w, r, sess, http.StatusOK, "", map[string]string{"updated": "Policy updated.", "removed": "Policy removed."}[r.URL.Query().Get("ok")])
}

func (s *Server) renderPolicy(w http.ResponseWriter, r *http.Request, sess *Session, status int, errMsg, notice string) {
	ctx, cancel := s.caCtx(r)
	defer cancel()
	p, err := s.opt.Settings.Admin.GetPolicy(ctx)
	if err != nil && errMsg == "" {
		errMsg = caErrMsg(err)
	}
	s.render(w, status, "settings_policy", pageData{Title: "Issuance policy", Session: sess, Error: errMsg, Notice: notice,
		Data: policyData{Policy: p, Types: ca.PolicyNameTypes}})
}

func (s *Server) policyAction(w http.ResponseWriter, r *http.Request, sess *Session) {
	f := r.PostFormValue
	ctx, cancel := s.caCtx(r)
	defer cancel()
	details := map[string]string{"action": f("action")}
	var err error
	ok := "updated"
	switch f("action") {
	case "add", "delete":
		values := lines(f("values"))
		details["list"], details["kind"], details["values"] = f("list"), f("kind"), strings.Join(values, ",")
		err = s.opt.Settings.Admin.ChangePolicyNames(ctx, f("list"), f("kind"), values, f("action") == "delete")
	case "wildcards":
		details["allow"] = f("allow")
		err = s.opt.Settings.Admin.SetWildcards(ctx, f("allow") == "yes")
	case "remove":
		if f("confirm") != "yes" {
			s.renderPolicy(w, r, sess, http.StatusBadRequest, "Tick the confirmation box to remove the policy.", "")
			return
		}
		ok = "removed"
		err = s.opt.Settings.Admin.RemovePolicy(ctx)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	s.settingsLog(r, sess, audit.CAPolicyChange, err, details)
	if err != nil {
		s.renderPolicy(w, r, sess, http.StatusBadRequest, caErrMsg(err), "")
		return
	}
	http.Redirect(w, r, "/settings/policy?ok="+ok, http.StatusSeeOther)
}

// ---- configuration (read only) ----

type configData struct {
	Path    string
	JSON    string
	Summary [][2]string
}

func (s *Server) configPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	d := configData{Path: s.opt.Settings.ConfigPath}
	var errMsg string
	b, err := os.ReadFile(d.Path)
	if err != nil {
		log.Printf("read ca.json: %v", err)
		errMsg = "ca.json is not mounted or not readable (set STEPCA_CONFIG and mount the file read-only)."
	} else {
		d.JSON = ca.RedactJSON(b)
		var c struct {
			Address   string                 `json:"address"`
			DNSNames  []string               `json:"dnsNames"`
			DB        *struct{ Type string } `json:"db"`
			Authority *struct {
				EnableAdmin bool            `json:"enableAdmin"`
				Claims      json.RawMessage `json:"claims"`
			} `json:"authority"`
			CRL *struct {
				Enabled bool `json:"enabled"`
			} `json:"crl"`
		}
		_ = json.Unmarshal(b, &c)
		add := func(k, v string) { d.Summary = append(d.Summary, [2]string{k, v}) }
		add("Listen address", c.Address)
		add("DNS names", strings.Join(c.DNSNames, ", "))
		if c.DB != nil {
			add("Database", c.DB.Type)
		}
		if c.Authority != nil {
			add("Remote management (admin API)", boolStr(c.Authority.EnableAdmin))
			if len(c.Authority.Claims) > 0 {
				add("Global claims", string(c.Authority.Claims))
			}
		}
		if c.CRL != nil {
			add("CRL", boolStr(c.CRL.Enabled))
		}
	}
	s.render(w, http.StatusOK, "settings_config", pageData{Title: "CA configuration", Session: sess, Data: d, Error: errMsg})
}
