// Package audit writes security-relevant events as JSON lines to an
// append-only file and mirrors them to stdout.
package audit

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event names.
const (
	LoginSuccess   = "login.success"
	LoginFailure   = "login.failure"
	LoginLocked    = "login.locked"
	Logout         = "logout"
	SessionExpired = "session.expired"
	PasswordChange = "password.change"
	PasswordFail   = "password.change.failure"
	UserCreate     = "user.create"
	UserDelete     = "user.delete"
	UserPassword   = "user.password.reset"
	UserRole       = "user.role"
	CertRevoke     = "cert.revoke"
	RequestSubmit  = "request.submit"
	RequestApprove = "request.approve"
	RequestReject  = "request.reject"
	RequestError   = "request.issue_failed"
	RequestDenied  = "request.denied"
	AccessDenied   = "access.denied"

	CAProvisionerAdd    = "ca.provisioner.add"
	CAProvisionerUpdate = "ca.provisioner.update"
	CAProvisionerRemove = "ca.provisioner.remove"
	CAAdminAdd          = "ca.admin.add"
	CAAdminUpdate       = "ca.admin.update"
	CAAdminRemove       = "ca.admin.remove"
	CAPolicyChange      = "ca.policy.change"
	CertDownload        = "cert.download"
	TLSIssue            = "tls.issue"
	TLSRenew            = "tls.renew"
	TLSError            = "tls.error"
	CSRFReject          = "request.csrf_rejected"
	ServerStart         = "server.start"
)

// Entry is one audit record.
type Entry struct {
	Time    time.Time         `json:"time"`
	Event   string            `json:"event"`
	User    string            `json:"user,omitempty"`
	IP      string            `json:"ip,omitempty"`
	Success bool              `json:"success"`
	Details map[string]string `json:"details,omitempty"`
}

// Logger appends entries to a file.
type Logger struct {
	mu     sync.Mutex
	path   string
	f      *os.File
	mirror io.Writer
}

// Open opens (creating if needed) the audit log in append-only mode.
func Open(path string, mirror io.Writer) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{path: path, f: f, mirror: mirror}, nil
}

// Log records an event. Errors writing the audit log are reported on stderr;
// they never abort the request.
func (l *Logger) Log(event, user, ip string, success bool, details map[string]string) {
	e := Entry{Time: time.Now().UTC(), Event: event, User: user, IP: ip, Success: success, Details: details}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(b); err != nil {
		os.Stderr.WriteString("audit: write failed: " + err.Error() + "\n")
	}
	_ = l.f.Sync()
	if l.mirror != nil {
		l.mirror.Write(append([]byte("AUDIT "), b...))
	}
}

// Recent returns up to n most recent entries, newest first.
func (l *Logger) Recent(n int) ([]Entry, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ring := make([]Entry, 0, n)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if len(ring) == n {
			ring = ring[1:]
		}
		ring = append(ring, e)
	}
	for i, j := 0, len(ring)-1; i < j; i, j = i+1, j-1 {
		ring[i], ring[j] = ring[j], ring[i]
	}
	return ring, sc.Err()
}

// Close closes the file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
