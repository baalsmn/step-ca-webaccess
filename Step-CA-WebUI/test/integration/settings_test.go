//go:build integration

package integration

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// provJSON reads a provisioner straight from step-ca (not through the UI).
func provJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	out := compose(t, "exec", "-T", "step-ca", "step", "ca", "provisioner", "list",
		"--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
	var list []map[string]any
	if err := json.Unmarshal([]byte(out[strings.Index(out, "["):]), &list); err != nil {
		t.Fatalf("parse provisioner list: %v", err)
	}
	for _, p := range list {
		if p["name"] == name {
			return p
		}
	}
	return nil
}

func expectOK(t *testing.T, resp *http.Response, body, wantQuery string) {
	t.Helper()
	if resp.Request.URL.Query().Get("ok") != wantQuery {
		i := strings.Index(body, `class="alert error"`)
		msg := ""
		if i >= 0 {
			msg = body[i:min(len(body), i+400)]
		}
		t.Fatalf("expected ok=%s, got %d %s %s", wantQuery, resp.StatusCode, resp.Request.URL, msg)
	}
}

func TestCASettingsProvisioners(t *testing.T) {
	admin := client(t, caPool(t))
	login(t, admin)
	name := "it-jwk-" + time.Now().Format("150405")

	resp, body := post(t, admin, "/settings/provisioners", url.Values{"csrf": {csrf(t, admin)}, "type": {"JWK"},
		"name": {name}, "password": {"provisioner-pass-12"}, "x509_max": {"48h"}, "x509_default": {"12h"}, "disable_renewal": {"yes"}})
	expectOK(t, resp, body, "created")
	p := provJSON(t, name)
	if p == nil {
		t.Fatal("provisioner not created in step-ca")
	}
	claims, _ := p["claims"].(map[string]any)
	if claims["maxTLSCertDuration"] != "48h0m0s" || claims["defaultTLSCertDuration"] != "12h0m0s" || claims["disableRenewal"] != true {
		t.Fatalf("claims not applied: %v", claims)
	}
	if _, page := get(t, admin, "/settings/provisioners/"+name); strings.Contains(page, "eyJhbGciOi") {
		t.Fatal("encrypted key shown unredacted")
	}

	// Edit: re-enable renewal, allow after expiry, add a template.
	tpl := `{"subject": {{ toJson .Subject }}, "sans": {{ toJson .SANs }}}`
	resp, body = post(t, admin, "/settings/provisioners/"+name, url.Values{"csrf": {csrf(t, admin)},
		"x509_max": {"72h"}, "allow_renewal_after_expiry": {"yes"}, "x509_template": {tpl}})
	expectOK(t, resp, body, "updated")
	p = provJSON(t, name)
	claims, _ = p["claims"].(map[string]any)
	if claims["maxTLSCertDuration"] != "72h0m0s" || claims["disableRenewal"] == true || claims["allowRenewalAfterExpiry"] != true {
		t.Fatalf("update not applied: %v", claims)
	}
	if !strings.Contains(mustJSON(p["options"]), "toJson .Subject") {
		t.Fatalf("template not stored: %v", p["options"])
	}

	// ACME provisioner with chosen challenges.
	acme := name + "-acme"
	resp, body = post(t, admin, "/settings/provisioners", url.Values{"csrf": {csrf(t, admin)}, "type": {"ACME"},
		"name": {acme}, "challenge": {"http-01", "dns-01"}})
	expectOK(t, resp, body, "created")
	if ch := mustJSON(provJSON(t, acme)["challenges"]); ch != `["http-01","dns-01"]` {
		t.Fatalf("challenges = %s", ch)
	}

	// The UI's own provisioner cannot be removed; others need the name typed.
	if resp, _ := post(t, admin, "/settings/provisioners/admin/remove", url.Values{"csrf": {csrf(t, admin)}, "confirm": {"admin"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("removing the UI's provisioner: %d", resp.StatusCode)
	}
	if resp, _ := post(t, admin, "/settings/provisioners/"+acme+"/remove", url.Values{"csrf": {csrf(t, admin)}, "confirm": {"wrong"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("remove without confirmation: %d", resp.StatusCode)
	}
	resp, body = post(t, admin, "/settings/provisioners/"+acme+"/remove", url.Values{"csrf": {csrf(t, admin)}, "confirm": {acme}})
	expectOK(t, resp, body, "removed")
	if provJSON(t, acme) != nil {
		t.Fatal("provisioner still present in step-ca")
	}

	// Requesters cannot reach CA settings.
	alice := requester(t)
	if resp, _ := get(t, alice, "/settings/provisioners"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("requester reached settings: %d", resp.StatusCode)
	}
	log := compose(t, "exec", "-T", "webui", "cat", "/data/audit.log")
	for _, ev := range []string{"ca.provisioner.add", "ca.provisioner.update", "ca.provisioner.remove"} {
		if !strings.Contains(log, `"event":"`+ev+`"`) {
			t.Errorf("audit log has no %s", ev)
		}
	}
	if strings.Contains(log, "provisioner-pass-12") {
		t.Error("provisioner password in audit log")
	}
}

func waitCA(t *testing.T) {
	t.Helper()
	for i := 0; i < 30; i++ {
		if _, err := composeErr("exec", "-T", "step-ca", "step", "ca", "health", "--ca-url", "https://localhost:9000",
			"--root", "/home/step/certs/root_ca.crt"); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("step-ca did not come back")
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCASettingsAdminsPolicyConfig(t *testing.T) {
	admin := client(t, caPool(t))
	login(t, admin)
	subj := "ops-" + time.Now().Format("150405")
	resp, body := post(t, admin, "/settings/admins", url.Values{"csrf": {csrf(t, admin)}, "action": {"add"},
		"subject": {subj}, "provisioner": {"admin"}})
	expectOK(t, resp, body, "added")
	admins := compose(t, "exec", "-T", "webui", "sh", "-c",
		"PAGER=cat step ca admin list --admin-cert /data/tls/admin/admin.crt --admin-key /data/tls/admin/admin.key --ca-url https://step-ca:9000 --root /stepca/certs/root_ca.crt")
	if !regexp.MustCompile(regexp.QuoteMeta(subj) + `\t+admin \(JWK\)\t+ADMIN`).MatchString(admins) {
		t.Fatalf("admin not in step-ca:\n%s", admins)
	}
	resp, body = post(t, admin, "/settings/admins", url.Values{"csrf": {csrf(t, admin)}, "action": {"update"},
		"subject": {subj}, "provisioner": {"admin"}, "super": {"yes"}})
	expectOK(t, resp, body, "updated")
	if _, page := get(t, admin, "/settings/admins"); !strings.Contains(page, subj) {
		t.Fatal("admin not listed")
	}
	if resp, _ := post(t, admin, "/settings/admins", url.Values{"csrf": {csrf(t, admin)}, "action": {"remove"},
		"subject": {"step"}, "provisioner": {"admin"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("removing the UI's own CA admin: %d", resp.StatusCode)
	}

	if _, page := get(t, admin, "/settings/policy"); !strings.Contains(page, "No policy is set") || strings.Contains(page, `class="alert error"`) {
		t.Fatal("policy page with no policy is wrong")
	}
	if _, page := get(t, admin, "/settings/provisioners/admin"); strings.Contains(page, `name="force_cn" value="yes" checked`) {
		t.Fatal("unset option shown as ticked")
	}
	// Policy: an allow list that would lock out admins is refused by the CA.
	resp, body = post(t, admin, "/settings/policy", url.Values{"csrf": {csrf(t, admin)}, "action": {"add"},
		"list": {"allow"}, "kind": {"dns"}, "values": {"*.lan"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "lock out") {
		t.Fatalf("expected lock-out refusal, got %d", resp.StatusCode)
	}
	resp, body = post(t, admin, "/settings/policy", url.Values{"csrf": {csrf(t, admin)}, "action": {"add"},
		"list": {"deny"}, "kind": {"dns"}, "values": {"forbidden.lan"}})
	expectOK(t, resp, body, "updated")
	resp, body = post(t, admin, "/settings/policy", url.Values{"csrf": {csrf(t, admin)}, "action": {"wildcards"}, "allow": {"yes"}})
	expectOK(t, resp, body, "updated")
	// The CA now refuses a denied name.
	out, err := composeErr("exec", "-T", "step-ca", "step", "ca", "certificate", "forbidden.lan", "/tmp/f.crt", "/tmp/f.key",
		"--provisioner", "admin", "--provisioner-password-file", "/run/secrets/ca_password", "--force")
	if err == nil {
		t.Fatalf("CA issued a denied name: %s", out)
	}
	_, page := get(t, admin, "/settings/policy")
	if !strings.Contains(page, "forbidden.lan") || !strings.Contains(page, "<strong>allowed</strong>") {
		t.Fatal("policy page does not show the policy")
	}
	resp, body = post(t, admin, "/settings/policy", url.Values{"csrf": {csrf(t, admin)}, "action": {"remove"}, "confirm": {"yes"}})
	expectOK(t, resp, body, "removed")
	if _, err := composeErr("exec", "-T", "step-ca", "step", "ca", "certificate", "forbidden.lan", "/tmp/f.crt", "/tmp/f.key",
		"--provisioner", "admin", "--provisioner-password-file", "/run/secrets/ca_password", "--force"); err != nil {
		t.Fatal("name still refused after removing the policy")
	}

	// step-ca 0.30 keeps a freshly promoted super admin as "the last super
	// admin" in its cache until it restarts; the UI explains that.
	resp, body = post(t, admin, "/settings/admins", url.Values{"csrf": {csrf(t, admin)}, "action": {"remove"},
		"subject": {subj}, "provisioner": {"admin"}})
	if resp.StatusCode == http.StatusBadRequest {
		if !strings.Contains(body, "restart step-ca") {
			t.Fatalf("unexpected remove error: %d", resp.StatusCode)
		}
		compose(t, "restart", "step-ca")
		waitCA(t)
		resp, body = post(t, admin, "/settings/admins", url.Values{"csrf": {csrf(t, admin)}, "action": {"remove"},
			"subject": {subj}, "provisioner": {"admin"}})
	}
	expectOK(t, resp, body, "removed")

	// Configuration page: shows ca.json, secrets redacted.
	_, cfg := get(t, admin, "/settings/config")
	if !strings.Contains(cfg, "enableAdmin") || !strings.Contains(cfg, "badgerv2") {
		t.Fatal("configuration page does not show ca.json")
	}
	log := compose(t, "exec", "-T", "webui", "cat", "/data/audit.log")
	for _, ev := range []string{"ca.admin.add", "ca.admin.update", "ca.admin.remove", "ca.policy.change"} {
		if !strings.Contains(log, `"event":"`+ev+`"`) {
			t.Errorf("audit log has no %s", ev)
		}
	}
}
