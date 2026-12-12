package ca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Admin manages step-ca through its admin API ("remote management", which
// needs "enableAdmin": true in ca.json). It authenticates with a short-lived
// admin certificate that it obtains from the admin's JWK provisioner and
// reuses until it nears expiry, so admin actions do not each leave a new
// certificate in the CA database.
type Admin struct {
	Client            *Client
	Subject           string // CA admin subject, "step" by default
	Provisioner       string // JWK provisioner the admin belongs to
	PasswordFile      string
	Dir               string // where the admin certificate is cached
	mu                sync.Mutex
	certFile, keyFile string
}

// ErrAdminDisabled is returned when the CA does not have remote management on.
var ErrAdminDisabled = errors.New(`remote management is not enabled on this CA. Set "enableAdmin": true in the authority section of ca.json (DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true for a new Docker CA) and restart step-ca`)

func (a *Admin) creds(ctx context.Context) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.certFile == "" {
		a.certFile, a.keyFile = filepath.Join(a.Dir, "admin.crt"), filepath.Join(a.Dir, "admin.key")
	}
	if !a.certValid() {
		if err := os.MkdirAll(a.Dir, 0o700); err != nil {
			return nil, err
		}
		_, err := a.Client.run(ctx, "ca", "certificate", a.Subject, a.certFile, a.keyFile,
			"--provisioner", a.Provisioner, "--password-file", a.PasswordFile,
			"--ca-url", a.Client.CAURL, "--root", a.Client.Root(), "--force")
		if err != nil {
			return nil, fmt.Errorf("obtain admin certificate: %w", err)
		}
		_ = os.Chmod(a.keyFile, 0o600)
	}
	return []string{"--admin-cert", a.certFile, "--admin-key", a.keyFile,
		"--ca-url", a.Client.CAURL, "--root", a.Client.Root()}, nil
}

func (a *Admin) certValid() bool {
	pair, err := tls.LoadX509KeyPair(a.certFile, a.keyFile)
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	return time.Until(leaf.NotAfter) > time.Hour
}

// run executes an admin command. Flags in args must precede positionals, so
// the credentials are appended after the subcommand words given in cmd.
func (a *Admin) run(ctx context.Context, cmd []string, rest ...string) (string, error) {
	creds, err := a.creds(ctx)
	if err != nil {
		return "", err
	}
	args := append(append(append([]string{}, cmd...), creds...), rest...)
	out, err := a.Client.run(ctx, args...)
	if err != nil && isAdminDisabled(err) {
		return "", ErrAdminDisabled
	}
	return out, err
}

// isAdminDisabled recognises the CA's answer when the admin API is off: the
// endpoints 404 with a body the CLI cannot decode.
func isAdminDisabled(err error) bool {
	m := err.Error()
	return strings.Contains(m, "AdminClientError") || strings.Contains(m, "cannot unmarshal number")
}

// ---- provisioners ----

// Claims are the provisioner limits shown and edited in the UI.
type Claims struct {
	MinTLSDur               string `json:"minTLSCertDuration,omitempty"`
	MaxTLSDur               string `json:"maxTLSCertDuration,omitempty"`
	DefaultTLSDur           string `json:"defaultTLSCertDuration,omitempty"`
	DisableRenewal          bool   `json:"disableRenewal,omitempty"`
	AllowRenewalAfterExpiry bool   `json:"allowRenewalAfterExpiry,omitempty"`
	EnableSSHCA             bool   `json:"enableSSHCA,omitempty"`
	MinUserSSHDur           string `json:"minUserSSHCertDuration,omitempty"`
	MaxUserSSHDur           string `json:"maxUserSSHCertDuration,omitempty"`
	DefaultUserSSHDur       string `json:"defaultUserSSHCertDuration,omitempty"`
	MinHostSSHDur           string `json:"minHostSSHCertDuration,omitempty"`
	MaxHostSSHDur           string `json:"maxHostSSHCertDuration,omitempty"`
	DefaultHostSSHDur       string `json:"defaultHostSSHCertDuration,omitempty"`
}

// Provisioner is the subset of a provisioner the UI understands, plus the
// full (redacted) JSON.
type Provisioner struct {
	Type                  string   `json:"type"`
	Name                  string   `json:"name"`
	Claims                *Claims  `json:"claims,omitempty"`
	Challenges            []string `json:"challenges,omitempty"`
	RequireEAB            bool     `json:"requireEAB,omitempty"`
	ForceCN               bool     `json:"forceCN,omitempty"`
	ClientID              string   `json:"clientID,omitempty"`
	ConfigurationEndpoint string   `json:"configurationEndpoint,omitempty"`
	Domains               []string `json:"domains,omitempty"`
	Admins                []string `json:"admins,omitempty"`
	Groups                []string `json:"groups,omitempty"`
	Options               *struct {
		X509 *struct {
			Template string `json:"template,omitempty"`
		} `json:"x509,omitempty"`
	} `json:"options,omitempty"`
	JSON string `json:"-"` // redacted, indented
}

// X509Template returns the provisioner's custom X.509 template, if any.
func (p *Provisioner) X509Template() string {
	if p.Options != nil && p.Options.X509 != nil {
		return p.Options.X509.Template
	}
	return ""
}

// ListProvisioners uses the CA's public provisioner list.
func (a *Admin) ListProvisioners(ctx context.Context) ([]*Provisioner, error) {
	out, err := a.Client.run(ctx, "ca", "provisioner", "list", "--ca-url", a.Client.CAURL, "--root", a.Client.Root())
	if err != nil {
		return nil, err
	}
	var raws []json.RawMessage
	if err := json.Unmarshal([]byte(out), &raws); err != nil {
		return nil, fmt.Errorf("parse provisioner list: %w", err)
	}
	var list []*Provisioner
	for _, raw := range raws {
		p := &Provisioner{}
		if err := json.Unmarshal(raw, p); err != nil {
			continue
		}
		p.JSON = RedactJSON(raw)
		list = append(list, p)
	}
	return list, nil
}

// GetProvisioner finds one provisioner by name.
func (a *Admin) GetProvisioner(ctx context.Context, name string) (*Provisioner, error) {
	list, err := a.ListProvisioners(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range list {
		if p.Name == name {
			return p, nil
		}
	}
	return nil, nil
}

// EditableTypes are the provisioner types the UI can create.
var EditableTypes = []string{"JWK", "ACME", "OIDC", "X5C"}

// ACMEChallenges are the challenge types offered for ACME provisioners.
var ACMEChallenges = []string{"http-01", "dns-01", "tls-alpn-01", "device-attest-01"}

// ProvisionerSpec carries the fields of the add/edit forms. Nil pointers and
// empty strings mean "leave unchanged" on update.
type ProvisionerSpec struct {
	Name, Type string
	// JWK
	Password string // new JWK key password (create only)
	// ACME
	Challenges []string
	// OIDC
	ClientID, ClientSecret, ConfigEndpoint string
	Domains, OIDCAdmins, Groups            []string
	// X5C
	X5CRootsPEM string
	// Claims
	X509Min, X509Default, X509Max string
	DisableRenewal                *bool
	AllowRenewalAfterExpiry       *bool
	ForceCN                       *bool
	X509Template                  string
}

var (
	provNameRe = regexp.MustCompile(`^[A-Za-z0-9@._+-]{1,128}$`)
)

func validDur(s string) error {
	if s == "" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid duration %q (use e.g. 24h, 720h)", s)
	}
	return nil
}

// args turns the spec into step CLI flags; files are written to dir.
func (s *ProvisionerSpec) args(dir string, create bool) ([]string, error) {
	var args []string
	if create {
		if !provNameRe.MatchString(s.Name) {
			return nil, errors.New("provisioner name may contain letters, digits and @ . _ + -")
		}
		args = append(args, "--type", s.Type)
	}
	for _, d := range []string{s.X509Min, s.X509Default, s.X509Max} {
		if err := validDur(d); err != nil {
			return nil, err
		}
	}
	addIf := func(flag, v string) {
		if v != "" {
			args = append(args, flag, v)
		}
	}
	addIf("--x509-min-dur", s.X509Min)
	addIf("--x509-default-dur", s.X509Default)
	addIf("--x509-max-dur", s.X509Max)
	boolFlag := func(flag string, v *bool) {
		if v != nil {
			args = append(args, fmt.Sprintf("%s=%t", flag, *v))
		}
	}
	boolFlag("--disable-renewal", s.DisableRenewal)
	boolFlag("--allow-renewal-after-expiry", s.AllowRenewalAfterExpiry)
	boolFlag("--force-cn", s.ForceCN)
	if t := strings.TrimSpace(s.X509Template); t != "" {
		if !json.Valid([]byte(placeholderTemplate(t))) {
			return nil, errors.New("the X.509 template must be a JSON template (see smallstep's template docs)")
		}
		f := filepath.Join(dir, "x509.tpl")
		if err := os.WriteFile(f, []byte(t), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--x509-template", f)
	}
	switch s.Type {
	case "JWK":
		if create {
			if len(s.Password) < 12 {
				return nil, errors.New("the new JWK key password must have at least 12 characters")
			}
			f := filepath.Join(dir, "pw")
			if err := os.WriteFile(f, []byte(s.Password), 0o600); err != nil {
				return nil, err
			}
			args = append(args, "--create", "--password-file", f)
		}
	case "ACME":
		for _, c := range s.Challenges {
			if !contains(ACMEChallenges, c) {
				return nil, fmt.Errorf("unknown ACME challenge %q", c)
			}
			args = append(args, "--challenge", c)
		}
	case "OIDC":
		if create && (s.ClientID == "" || s.ConfigEndpoint == "") {
			return nil, errors.New("OIDC needs a client ID and a configuration endpoint")
		}
		addIf("--client-id", s.ClientID)
		addIf("--client-secret", s.ClientSecret)
		addIf("--configuration-endpoint", s.ConfigEndpoint)
		for _, d := range s.Domains {
			args = append(args, "--domain", d)
		}
		for _, d := range s.OIDCAdmins {
			args = append(args, "--admin", d)
		}
		for _, g := range s.Groups {
			args = append(args, "--group", g)
		}
	case "X5C":
		if strings.TrimSpace(s.X5CRootsPEM) != "" {
			f := filepath.Join(dir, "x5c-roots.pem")
			if err := os.WriteFile(f, []byte(s.X5CRootsPEM), 0o600); err != nil {
				return nil, err
			}
			args = append(args, "--x5c-roots", f)
		} else if create {
			return nil, errors.New("X5C needs the PEM root certificate(s) it trusts")
		}
	default:
		if create {
			return nil, fmt.Errorf("creating %s provisioners from the web UI is not supported; use the step CLI", s.Type)
		}
	}
	return args, nil
}

// placeholderTemplate replaces {{ ... }} actions so that a template can be
// sanity-checked as JSON.
func placeholderTemplate(t string) string {
	return regexp.MustCompile(`\{\{[^}]*\}\}`).ReplaceAllString(t, `"x"`)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// AddProvisioner creates a provisioner.
func (a *Admin) AddProvisioner(ctx context.Context, s *ProvisionerSpec) error {
	dir, err := os.MkdirTemp("", "prov-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	args, err := s.args(dir, true)
	if err != nil {
		return err
	}
	_, err = a.run(ctx, []string{"ca", "provisioner", "add"}, append(args, s.Name)...)
	return err
}

// UpdateProvisioner changes an existing provisioner.
func (a *Admin) UpdateProvisioner(ctx context.Context, s *ProvisionerSpec) error {
	dir, err := os.MkdirTemp("", "prov-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	args, err := s.args(dir, false)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("nothing to change")
	}
	_, err = a.run(ctx, []string{"ca", "provisioner", "update"}, append(args, s.Name)...)
	return err
}

// RemoveProvisioner deletes a provisioner.
func (a *Admin) RemoveProvisioner(ctx context.Context, name string) error {
	_, err := a.run(ctx, []string{"ca", "provisioner", "remove"}, name)
	return err
}

// ---- admins ----

// CAAdmin is one row of `step ca admin list`.
type CAAdmin struct {
	Subject, Provisioner, ProvisionerType string
	Super                                 bool
}

// ListAdmins returns the CA administrators.
func (a *Admin) ListAdmins(ctx context.Context) ([]CAAdmin, error) {
	out, err := a.run(ctx, []string{"ca", "admin", "list"})
	if err != nil {
		return nil, err
	}
	var list []CAAdmin
	for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
		// Columns are separated by one or more tabs.
		cols := strings.FieldsFunc(line, func(r rune) bool { return r == '\t' })
		if i == 0 || len(cols) < 3 {
			continue
		}
		prov, typ := cols[1], ""
		if j := strings.LastIndex(prov, " ("); j > 0 && strings.HasSuffix(prov, ")") {
			prov, typ = prov[:j], prov[j+2:len(prov)-1]
		}
		list = append(list, CAAdmin{Subject: cols[0], Provisioner: prov, ProvisionerType: typ, Super: cols[2] == "SUPER_ADMIN"})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Subject < list[j].Subject })
	return list, nil
}

var adminSubjectRe = regexp.MustCompile(`^[^\s\x00-\x1f]{1,256}$`)

// AddAdmin creates a CA admin.
func (a *Admin) AddAdmin(ctx context.Context, subject, provisioner string, super bool) error {
	if !adminSubjectRe.MatchString(subject) || !provNameRe.MatchString(provisioner) {
		return errors.New("invalid subject or provisioner name")
	}
	_, err := a.run(ctx, []string{"ca", "admin", "add"}, fmt.Sprintf("--super=%t", super), subject, provisioner)
	return err
}

// UpdateAdmin changes the admin type.
func (a *Admin) UpdateAdmin(ctx context.Context, subject, provisioner string, super bool) error {
	_, err := a.run(ctx, []string{"ca", "admin", "update"}, fmt.Sprintf("--super=%t", super), "--provisioner", provisioner, subject)
	return superAdminErr(err)
}

// ErrSuperAdminCache explains a step-ca quirk: right after a super admin is
// added or promoted, the CA's in-memory admin cache may refuse to remove or
// demote it as "the last super admin". A CA restart clears it.
var ErrSuperAdminCache = errors.New("step-ca refused because its in-memory admin cache counts this as the last super admin. " +
	"This happens with super admins added or promoted since the CA last started; restart step-ca and try again")

// RemoveAdmin deletes a CA admin.
func (a *Admin) RemoveAdmin(ctx context.Context, subject, provisioner string) error {
	_, err := a.run(ctx, []string{"ca", "admin", "remove"}, "--provisioner", provisioner, subject)
	return superAdminErr(err)
}

func superAdminErr(err error) error {
	if err != nil && (strings.Contains(err.Error(), "last super admin")) {
		return fmt.Errorf("%w (%v)", ErrSuperAdminCache, err)
	}
	return err
}

// ---- authority issuance policy ----

// NameList is one allow or deny list.
type NameList struct {
	CommonNames    []string `json:"cn,omitempty"`
	DNSDomains     []string `json:"dns,omitempty"`
	IPRanges       []string `json:"ip,omitempty"`
	EmailAddresses []string `json:"email,omitempty"`
	URIDomains     []string `json:"uri,omitempty"`
}

// Policy is the authority-wide X.509 issuance policy.
type Policy struct {
	X509 struct {
		Allow              NameList `json:"allow"`
		Deny               NameList `json:"deny"`
		AllowWildcardNames bool     `json:"allowWildcardNames"`
	} `json:"x509"`
	JSON string `json:"-"`
}

// PolicyNameTypes are the name kinds a policy can list.
var PolicyNameTypes = []string{"dns", "ip", "email", "uri", "cn"}

// GetPolicy returns the authority policy; nil if none is set.
func (a *Admin) GetPolicy(ctx context.Context) (*Policy, error) {
	out, err := a.run(ctx, []string{"ca", "policy", "authority", "view"})
	if err != nil {
		if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "does not exist") {
			return nil, nil
		}
		return nil, err
	}
	out = strings.TrimSpace(out)
	if !strings.HasPrefix(out, "{") { // "certificate issuance policy does not exist"
		return nil, nil
	}
	p := &Policy{}
	if err := json.Unmarshal([]byte(out), p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	p.JSON = strings.TrimSpace(out)
	return p, nil
}

// ChangePolicyNames adds (or removes) values on the allow or deny list.
func (a *Admin) ChangePolicyNames(ctx context.Context, list, kind string, values []string, remove bool) error {
	if list != "allow" && list != "deny" {
		return errors.New("list must be allow or deny")
	}
	if !contains(PolicyNameTypes, kind) {
		return fmt.Errorf("unknown name type %q", kind)
	}
	if len(values) == 0 {
		return errors.New("enter at least one value")
	}
	var rest []string
	if remove {
		rest = append(rest, "--remove")
	}
	_, err := a.run(ctx, []string{"ca", "policy", "authority", "x509", list, kind}, append(rest, values...)...)
	return err
}

// SetWildcards allows or denies wildcard names.
func (a *Admin) SetWildcards(ctx context.Context, allow bool) error {
	v := "deny"
	if allow {
		v = "allow"
	}
	_, err := a.run(ctx, []string{"ca", "policy", "authority", "x509", "wildcards", v})
	return err
}

// RemovePolicy deletes the whole authority policy.
func (a *Admin) RemovePolicy(ctx context.Context) error {
	_, err := a.run(ctx, []string{"ca", "policy", "authority", "remove"})
	return err
}

// ---- redaction ----

var secretKeys = regexp.MustCompile(`(?i)(password|secret|encryptedkey|privatekey|pin|token|credentials)`)

// RedactJSON pretty-prints JSON with secret-looking values replaced.
func RedactJSON(raw []byte) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	v = redact(v)
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if secretKeys.MatchString(k) {
				if _, isMap := val.(map[string]any); !isMap {
					t[k] = "[redacted]"
					continue
				}
			}
			if strings.EqualFold(k, "uri") {
				if s, ok := val.(string); ok && strings.Contains(s, "pin") {
					t[k] = "[redacted]"
					continue
				}
			}
			t[k] = redact(val)
		}
		return t
	case []any:
		for i := range t {
			t[i] = redact(t[i])
		}
		return t
	}
	return v
}
