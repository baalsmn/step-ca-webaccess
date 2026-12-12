package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/audit"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/certs"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/requests"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/users"
)

type certDetailData struct {
	Cert    *certs.Cert
	Request *requests.Request // the UI request that produced this cert, if any
}

// reasonCodeSuperseded is used when a renewal revokes the old certificate.
const reasonCodeSuperseded = 4

func (s *Server) caCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 90*time.Second)
}

// revokeCert revokes any certificate known to the CA (admins only).
func (s *Server) revokeCert(w http.ResponseWriter, r *http.Request, sess *Session) {
	serial := r.PathValue("serial")
	c := s.findCert(w, r, sess)
	if c == nil {
		return
	}
	code, err := strconv.Atoi(r.PostFormValue("reason_code"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	fail := func(msg string) {
		s.opt.Audit.Log(audit.CertRevoke, sess.User, clientIP(r), false, map[string]string{"serial": serial, "cn": c.CommonName, "error": msg})
		s.render(w, http.StatusBadRequest, "cert", pageData{Title: c.CommonName, Session: sess, Data: certDetailData{Cert: c}, Error: msg})
	}
	switch {
	case c.Status == certs.StatusRevoked:
		fail("This certificate is already revoked.")
		return
	case r.PostFormValue("confirm") != "yes":
		fail("Tick the confirmation box to revoke.")
		return
	case err != nil:
		fail("Choose a revocation reason.")
		return
	case len(reason) > 200:
		fail("The reason text is limited to 200 characters.")
		return
	}
	ctx, cancel := s.caCtx(r)
	defer cancel()
	if err := s.opt.CA.Revoke(ctx, serial, code, reason); err != nil {
		log.Printf("revoke %s: %v", serial, err)
		fail("The CA refused the revocation: " + err.Error())
		return
	}
	s.opt.Audit.Log(audit.CertRevoke, sess.User, clientIP(r), true, map[string]string{
		"serial": serial, "cn": c.CommonName, "reason_code": strconv.Itoa(code), "reason": reason})
	s.opt.Certs.Get(true)
	http.Redirect(w, r, "/certs/"+serial+"?ok=revoked", http.StatusSeeOther)
}

type requestListData struct {
	Requests []*requests.Request
	All      bool
}

func (s *Server) requestList(w http.ResponseWriter, r *http.Request, sess *Session) {
	owner := sess.User
	if sess.Role == users.RoleAdmin {
		owner = ""
	}
	s.render(w, http.StatusOK, "requests", pageData{Title: "Certificate requests", Session: sess,
		Data: requestListData{Requests: s.opt.Requests.List(owner), All: owner == ""}})
}

type requestNewData struct {
	CSR, NotAfter, Comment string
	MaxValidity            time.Duration
}

func (s *Server) requestNewPage(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.render(w, http.StatusOK, "request_new", pageData{Title: "New certificate request", Session: sess,
		Data: requestNewData{MaxValidity: s.opt.MaxValidity}})
}

func (s *Server) requestSubmit(w http.ResponseWriter, r *http.Request, sess *Session) {
	d := requestNewData{
		CSR:         r.PostFormValue("csr"),
		NotAfter:    strings.TrimSpace(r.PostFormValue("not_after")),
		Comment:     r.PostFormValue("comment"),
		MaxValidity: s.opt.MaxValidity,
	}
	err := requests.ValidateNotAfter(d.NotAfter, s.opt.MaxValidity)
	var rq *requests.Request
	if err == nil {
		rq, err = s.opt.Requests.Submit(sess.User, d.CSR, d.NotAfter, d.Comment)
	}
	if err != nil {
		s.opt.Audit.Log(audit.RequestSubmit, sess.User, clientIP(r), false, map[string]string{"error": err.Error()})
		s.render(w, http.StatusBadRequest, "request_new", pageData{Title: "New certificate request", Session: sess, Data: d, Error: err.Error()})
		return
	}
	s.opt.Audit.Log(audit.RequestSubmit, sess.User, clientIP(r), true, map[string]string{
		"request": rq.ID, "cn": rq.CommonName, "sans": strings.Join(rq.SANs, ",")})
	http.Redirect(w, r, "/requests/"+rq.ID+"?ok=submitted", http.StatusSeeOther)
}

// loadRequest returns the request if sess may see it; otherwise it renders 404.
func (s *Server) loadRequest(w http.ResponseWriter, r *http.Request, sess *Session) *requests.Request {
	rq, err := s.opt.Requests.Get(r.PathValue("id"))
	if err != nil || (sess.Role != users.RoleAdmin && rq.Requester != sess.User) {
		s.render(w, http.StatusNotFound, "error", pageData{Title: "Not found", Session: sess, Error: "Request not found."})
		return nil
	}
	return rq
}

type requestDetailData struct {
	Request     *requests.Request
	Previous    *requests.Request
	CanApprove  bool
	SelfBlocked bool
}

var requestNotices = map[string]string{
	"submitted": "Request submitted. An administrator will review it.",
	"approved":  "Request approved and certificate issued.",
	"rejected":  "Request rejected.",
}

func (s *Server) renderRequest(w http.ResponseWriter, status int, sess *Session, rq *requests.Request, errMsg, notice string) {
	d := requestDetailData{Request: rq}
	if rq.RenewsID != "" {
		d.Previous, _ = s.opt.Requests.Get(rq.RenewsID)
	}
	if sess.Role == users.RoleAdmin && rq.Status == requests.Pending {
		d.SelfBlocked = s.opt.RequireSeparateApprover && rq.Requester == sess.User
		d.CanApprove = !d.SelfBlocked
	}
	s.render(w, status, "request", pageData{Title: "Request " + rq.ID, Session: sess, Data: d, Error: errMsg, Notice: notice})
}

func (s *Server) requestDetail(w http.ResponseWriter, r *http.Request, sess *Session) {
	if rq := s.loadRequest(w, r, sess); rq != nil {
		s.renderRequest(w, http.StatusOK, sess, rq, "", requestNotices[r.URL.Query().Get("ok")])
	}
}

func (s *Server) requestCert(w http.ResponseWriter, r *http.Request, sess *Session) {
	rq := s.loadRequest(w, r, sess)
	if rq == nil {
		return
	}
	if rq.Status != requests.Approved {
		s.renderRequest(w, http.StatusNotFound, sess, rq, "No certificate has been issued for this request.", "")
		return
	}
	s.opt.Audit.Log(audit.CertDownload, sess.User, clientIP(r), true, map[string]string{"serial": rq.CertSerial, "request": rq.ID})
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.crt"`, safeName(rq.CommonName, rq.ID)))
	w.Write([]byte(rq.CertPEM))
}

func safeName(cn, fallback string) string {
	var b strings.Builder
	for _, r := range cn {
		if r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func (s *Server) requestApprove(w http.ResponseWriter, r *http.Request, sess *Session) {
	rq := s.loadRequest(w, r, sess)
	if rq == nil {
		return
	}
	ip := clientIP(r)
	note := r.PostFormValue("note")
	if s.opt.RequireSeparateApprover && rq.Requester == sess.User {
		s.opt.Audit.Log(audit.RequestDenied, sess.User, ip, false, map[string]string{"request": rq.ID, "reason": "self-approval not allowed"})
		s.renderRequest(w, http.StatusForbidden, sess, rq, "Another administrator has to approve your own request.", "")
		return
	}
	rq, err := s.opt.Requests.BeginApproval(rq.ID, sess.User)
	if err != nil {
		cur, _ := s.opt.Requests.Get(r.PathValue("id"))
		s.renderRequest(w, http.StatusConflict, sess, cur, "This request is no longer pending.", "")
		return
	}
	ctx, cancel := s.caCtx(r)
	defer cancel()
	chain, leaf, err := s.opt.CA.Sign(ctx, []byte(rq.CSR), rq.NotAfter)
	if err != nil {
		log.Printf("sign request %s: %v", rq.ID, err)
		_ = s.opt.Requests.FailApproval(rq.ID, err.Error())
		s.opt.Audit.Log(audit.RequestError, sess.User, ip, false, map[string]string{"request": rq.ID, "error": err.Error()})
		cur, _ := s.opt.Requests.Get(rq.ID)
		s.renderRequest(w, http.StatusBadGateway, sess, cur, "The CA refused to sign: "+err.Error(), "")
		return
	}
	serial := leaf.SerialNumber.String()
	if err := s.opt.Requests.FinishApproval(rq.ID, note, chain, serial, leaf.NotAfter); err != nil {
		log.Printf("record approval %s: %v", rq.ID, err)
	}
	s.opt.Audit.Log(audit.RequestApprove, sess.User, ip, true, map[string]string{
		"request": rq.ID, "requester": rq.Requester, "kind": rq.Kind, "cn": rq.CommonName,
		"serial": serial, "not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})

	notice := "approved"
	if rq.Kind == requests.KindRenewal && rq.RevokePrevious {
		if prev, err := s.opt.Requests.Get(rq.RenewsID); err == nil && prev.CertSerial != "" {
			err := s.opt.CA.Revoke(ctx, prev.CertSerial, reasonCodeSuperseded, "renewed by request "+rq.ID)
			s.opt.Audit.Log(audit.CertRevoke, sess.User, ip, err == nil, map[string]string{
				"serial": prev.CertSerial, "cn": prev.CommonName, "reason_code": strconv.Itoa(reasonCodeSuperseded),
				"reason": "renewed by request " + rq.ID, "error": errString(err)})
			if err != nil {
				s.opt.Certs.Get(true)
				cur, _ := s.opt.Requests.Get(rq.ID)
				s.renderRequest(w, http.StatusOK, sess, cur,
					"The new certificate was issued, but revoking the previous one failed: "+err.Error(), "")
				return
			}
		}
	}
	s.opt.Certs.Get(true)
	http.Redirect(w, r, "/requests/"+rq.ID+"?ok="+notice, http.StatusSeeOther)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) requestReject(w http.ResponseWriter, r *http.Request, sess *Session) {
	rq := s.loadRequest(w, r, sess)
	if rq == nil {
		return
	}
	note := strings.TrimSpace(r.PostFormValue("note"))
	if note == "" {
		s.renderRequest(w, http.StatusBadRequest, sess, rq, "Give a reason for the rejection.", "")
		return
	}
	if err := s.opt.Requests.Reject(rq.ID, sess.User, note); err != nil {
		msg := "Could not reject the request."
		if errors.Is(err, requests.ErrNotPending) {
			msg = "This request is no longer pending."
		}
		cur, _ := s.opt.Requests.Get(rq.ID)
		s.renderRequest(w, http.StatusConflict, sess, cur, msg, "")
		return
	}
	s.opt.Audit.Log(audit.RequestReject, sess.User, clientIP(r), true, map[string]string{
		"request": rq.ID, "requester": rq.Requester, "cn": rq.CommonName, "note": note})
	http.Redirect(w, r, "/requests/"+rq.ID+"?ok=rejected", http.StatusSeeOther)
}

// requestRenew queues a renewal (same CSR, new validity) for approval.
func (s *Server) requestRenew(w http.ResponseWriter, r *http.Request, sess *Session) {
	rq := s.loadRequest(w, r, sess)
	if rq == nil {
		return
	}
	notAfter := strings.TrimSpace(r.PostFormValue("not_after"))
	err := requests.ValidateNotAfter(notAfter, s.opt.MaxValidity)
	var nr *requests.Request
	if err == nil {
		nr, err = s.opt.Requests.SubmitRenewal(sess.User, rq.ID, notAfter, r.PostFormValue("comment"),
			r.PostFormValue("revoke_previous") == "yes")
	}
	if err != nil {
		s.opt.Audit.Log(audit.RequestSubmit, sess.User, clientIP(r), false, map[string]string{"renews": rq.ID, "error": err.Error()})
		s.renderRequest(w, http.StatusBadRequest, sess, rq, err.Error(), "")
		return
	}
	s.opt.Audit.Log(audit.RequestSubmit, sess.User, clientIP(r), true, map[string]string{
		"request": nr.ID, "kind": requests.KindRenewal, "renews": rq.ID, "cn": nr.CommonName})
	http.Redirect(w, r, "/requests/"+nr.ID+"?ok=submitted", http.StatusSeeOther)
}
