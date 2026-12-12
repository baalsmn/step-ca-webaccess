package ca

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRedactJSON(t *testing.T) {
	in := `{"name":"a","encryptedKey":"eyJ...","clientSecret":"s3cr3t","password":"pw","kms":{"type":"pkcs11","uri":"pkcs11:token=x?pin-value=1234"},"nested":[{"privateKey":"k"}],"x":1}`
	out := RedactJSON([]byte(in))
	for _, leak := range []string{"eyJ...", "s3cr3t", `"pw"`, "1234", `"k"`} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %s in %s", leak, out)
		}
	}
	if !strings.Contains(out, `"name": "a"`) || !strings.Contains(out, `"x": 1`) {
		t.Errorf("non-secret fields lost: %s", out)
	}
}

func TestSpecArgs(t *testing.T) {
	dir := t.TempDir()
	tr, fl := true, false
	s := &ProvisionerSpec{Name: "web", Type: "JWK", Password: "long-enough-pass", X509Max: "48h",
		DisableRenewal: &tr, ForceCN: &fl, X509Template: `{"subject": {{ toJson .Subject }}}`}
	args, err := s.args(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--type JWK", "--x509-max-dur 48h", "--disable-renewal=true", "--force-cn=false", "--create", "--password-file", "--x509-template"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "long-enough-pass") {
		t.Error("password passed on the command line")
	}
	b, _ := os.ReadFile(args[len(args)-1])
	if string(b) != "long-enough-pass" {
		t.Error("password file not written")
	}
	bad := []*ProvisionerSpec{
		{Name: "x y", Type: "JWK", Password: "long-enough-pass"},
		{Name: "a", Type: "JWK", Password: "short"},
		{Name: "a", Type: "ACME", Challenges: []string{"smtp-01"}},
		{Name: "a", Type: "OIDC"},
		{Name: "a", Type: "X5C"},
		{Name: "a", Type: "AWS"},
		{Name: "a", Type: "ACME", X509Max: "forever"},
		{Name: "a", Type: "ACME", X509Template: "not json {{ .Subject }}"},
	}
	for _, s := range bad {
		if _, err := s.args(dir, true); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	// Update with nothing set yields no flags.
	if a, _ := (&ProvisionerSpec{Name: "a", Type: "ACME"}).args(dir, false); len(a) != 0 {
		t.Errorf("empty update produced %v", a)
	}
}

func TestAdminErrors(t *testing.T) {
	if !isAdminDisabled(errors.New("json: cannot unmarshal number into Go value of type ca.AdminClientError")) {
		t.Error("disabled admin API not recognised")
	}
	err := superAdminErr(errors.New("cannot remove the last super admin"))
	if !errors.Is(err, ErrSuperAdminCache) {
		t.Error("super admin cache error not wrapped")
	}
}
