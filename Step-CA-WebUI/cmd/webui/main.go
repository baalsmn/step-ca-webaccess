// Command webui serves an HTTPS web interface for a step-ca installation.
//
//	webui                         run the server (default)
//	webui hash-password           read a password on stdin, print its Argon2id hash
//	webui user add NAME [ROLE]    create a user, ROLE admin (default) or requester (password read from stdin)
//	webui user role NAME ROLE     change a user's role
//	webui user passwd NAME        reset a user's password (password read from stdin)
//	webui user delete NAME        delete a user
//	webui user list               list users
//	webui version                 print the version
//	webui healthcheck             probe the local HTTPS server (Docker HEALTHCHECK)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/audit"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/ca"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/certs"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/config"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/requests"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/tlscert"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/users"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/version"
	"github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 0 || args[0] == "serve":
		err = serve()
	case args[0] == "version":
		fmt.Println(version.String())
	case args[0] == "healthcheck":
		err = healthcheck()
	case args[0] == "hash-password":
		err = hashPassword()
	case args[0] == "user":
		err = userCmd(args[1:])
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func dataDir() string {
	if d := os.Getenv("WEBUI_DATA_DIR"); d != "" {
		return d
	}
	return "/data"
}

func openStores() (*users.Store, *audit.Logger, error) {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	u, err := users.Open(filepath.Join(dir, "users.json"))
	if err != nil {
		return nil, nil, err
	}
	a, err := audit.Open(filepath.Join(dir, "audit.log"), os.Stdout)
	if err != nil {
		return nil, nil, err
	}
	return u, a, nil
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	store, auditLog, err := openStores()
	if err != nil {
		return err
	}
	defer auditLog.Close()
	if err := bootstrapAdmin(cfg, store, auditLog); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tm := tlscert.New(tlscert.Options{
		StepBinary:              cfg.StepBinary,
		CAURL:                   cfg.CAURL,
		RootCertPath:            cfg.RootCertPath,
		Fingerprint:             cfg.RootFingerprint,
		Provisioner:             cfg.Provisioner,
		ProvisionerPasswordFile: cfg.ProvisionerPasswordFile,
		CommonName:              cfg.TLSCommonName,
		SANs:                    cfg.TLSSANs,
		NotAfter:                cfg.TLSNotAfter,
		Dir:                     filepath.Join(cfg.DataDir, "tls"),
		CheckEvery:              cfg.TLSCheckEvery,
		OnEvent: func(event string, ok bool, details map[string]string) {
			auditLog.Log(event, "system", "", ok, details)
		},
	})
	startCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	err = tm.Ensure(startCtx)
	cancel()
	if err != nil {
		return err
	}
	go tm.Run(ctx)

	reader, err := certs.NewReader(cfg.DBType, cfg.DBDataSource, cfg.DBName)
	if err != nil {
		return err
	}
	reqStore, err := requests.Open(filepath.Join(cfg.DataDir, "requests.json"))
	if err != nil {
		return err
	}
	caClient := &ca.Client{
		StepBinary:   cfg.StepBinary,
		CAURL:        cfg.CAURL,
		Root:         tm.RootPath,
		Provisioner:  cfg.Provisioner,
		PasswordFile: cfg.ProvisionerPasswordFile,
		StepPath:     filepath.Join(cfg.DataDir, "tls", "step"),
	}
	settings := web.SettingsOptions{
		ProtectedProvisioners: []string{cfg.Provisioner, cfg.AdminProvisioner},
		AdminSubject:          cfg.AdminSubject,
		ConfigPath:            cfg.CAConfigPath,
	}
	if !cfg.DisableSettings {
		settings.Admin = &ca.Admin{
			Client:       caClient,
			Subject:      cfg.AdminSubject,
			Provisioner:  cfg.AdminProvisioner,
			PasswordFile: cfg.AdminPasswordFileCA,
			Dir:          filepath.Join(cfg.DataDir, "tls", "admin"),
		}
	}
	srv, err := web.New(web.Options{
		Settings:                settings,
		Users:                   store,
		Audit:                   auditLog,
		Requests:                reqStore,
		CA:                      caClient,
		RequireSeparateApprover: cfg.RequireSeparateApprover,
		MaxValidity:             cfg.MaxValidity,
		Certs:                   certs.NewCache(reader, cfg.CacheTTL),
		CACerts: func() (*x509.Certificate, []*x509.Certificate, error) {
			b, err := os.ReadFile(tm.RootPath())
			if err != nil {
				return nil, nil, err
			}
			block, _ := pem.Decode(b)
			if block == nil {
				return nil, nil, fmt.Errorf("%s: no PEM certificate", tm.RootPath())
			}
			root, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			return root, tm.Intermediates(), nil
		},
		Info: web.CAInfo{URL: cfg.PublicCAURL, WebUICert: func() string {
			if l := tm.Leaf(); l != nil {
				return fmt.Sprintf("certificate %s issued by %s, valid until %s",
					l.Subject.CommonName, l.Issuer.CommonName, l.NotAfter.UTC().Format("2006-01-02 15:04 UTC"))
			}
			return ""
		}},
		SessionIdle: cfg.SessionIdle,
		SessionMax:  cfg.SessionMax,
		MaxFailures: cfg.MaxFailures,
		Window:      cfg.FailureWindow,
		Lockout:     cfg.LockoutDuration,
	})
	if err != nil {
		return err
	}
	hs := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: srv,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: tm.GetCertificate,
		},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		hs.Shutdown(sctx)
	}()
	auditLog.Log(audit.ServerStart, "system", "", true, map[string]string{"addr": cfg.ListenAddr, "version": version.String()})
	log.Printf("Step-CA Web UI %s serving HTTPS on %s", version.String(), cfg.ListenAddr)
	if err := hs.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// bootstrapAdmin creates the first account when the store is empty.
func bootstrapAdmin(cfg *config.Config, store *users.Store, a *audit.Logger) error {
	if store.Count() > 0 {
		return nil
	}
	var hash, source string
	switch {
	case cfg.AdminPasswordHash != "":
		hash, source = cfg.AdminPasswordHash, "hash"
	case cfg.AdminPasswordFile != "":
		b, err := os.ReadFile(cfg.AdminPasswordFile)
		if err != nil {
			return fmt.Errorf("WEBUI_ADMIN_PASSWORD_FILE: %w", err)
		}
		pw := strings.TrimRight(string(b), "\r\n")
		if err := users.ValidatePassword(pw); err != nil {
			return fmt.Errorf("WEBUI_ADMIN_PASSWORD_FILE: %w", err)
		}
		if hash, err = users.HashPassword(pw); err != nil {
			return err
		}
		source = "file"
	default:
		pw := users.RandomPassword()
		var err error
		if hash, err = users.HashPassword(pw); err != nil {
			return err
		}
		source = "generated"
		log.Printf("created user %q with generated password: %s  (shown once; change it after signing in)", cfg.AdminUser, pw)
	}
	if err := store.Create(cfg.AdminUser, hash, users.RoleAdmin); err != nil {
		return fmt.Errorf("create admin user: %w", err)
	}
	a.Log(audit.UserCreate, cfg.AdminUser, "", true, map[string]string{"by": "bootstrap", "password_source": source})
	return nil
}

func readPassword(confirm bool) (string, error) {
	sc := bufio.NewScanner(os.Stdin)
	fmt.Fprint(os.Stderr, "Password: ")
	if !sc.Scan() {
		return "", errors.New("no password given on stdin")
	}
	pw := strings.TrimRight(sc.Text(), "\r")
	if confirm {
		fmt.Fprint(os.Stderr, "Confirm: ")
		if sc.Scan() && strings.TrimRight(sc.Text(), "\r") != pw {
			return "", errors.New("passwords do not match")
		}
	}
	fmt.Fprintln(os.Stderr)
	return pw, users.ValidatePassword(pw)
}

func hashPassword() error {
	pw, err := readPassword(false)
	if err != nil {
		return err
	}
	h, err := users.HashPassword(pw)
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

func userCmd(args []string) error {
	store, a, err := openStores()
	if err != nil {
		return err
	}
	defer a.Close()
	if len(args) == 1 && args[0] == "list" {
		for _, n := range store.List() {
			if u, err := store.Get(n); err == nil {
				fmt.Printf("%s\t%s\n", n, u.Role)
			}
		}
		return nil
	}
	usage := errors.New("usage: webui user add NAME [admin|requester] | passwd NAME | role NAME ROLE | delete NAME | list")
	if len(args) < 2 {
		return usage
	}
	name := args[1]
	role := users.RoleAdmin
	if len(args) == 3 && (args[0] == "add" || args[0] == "role") {
		role = args[2]
	} else if len(args) != 2 || args[0] == "role" {
		return usage
	}
	if !users.ValidRole(role) {
		return fmt.Errorf("unknown role %q (admin or requester)", role)
	}
	switch args[0] {
	case "role":
		err := store.SetRole(name, role)
		a.Log(audit.UserRole, name, "", err == nil, map[string]string{"by": "cli", "role": role})
		return err
	case "add", "passwd":
		pw, err := readPassword(false)
		if err != nil {
			return err
		}
		h, err := users.HashPassword(pw)
		if err != nil {
			return err
		}
		if args[0] == "add" {
			err = store.Create(name, h, role)
			a.Log(audit.UserCreate, name, "", err == nil, map[string]string{"by": "cli", "role": role})
		} else {
			err = store.SetPasswordHash(name, h)
			a.Log(audit.UserPassword, name, "", err == nil, map[string]string{"by": "cli"})
		}
		return err
	case "delete":
		err := store.Delete(name)
		a.Log(audit.UserDelete, name, "", err == nil, map[string]string{"by": "cli"})
		return err
	}
	return fmt.Errorf("unknown user command %q", args[0])
}

// healthcheck is used by the image's HEALTHCHECK. It only checks that the
// local listener answers over TLS; it skips verification because the name on
// the certificate need not resolve to 127.0.0.1.
func healthcheck() error {
	port := os.Getenv("WEBUI_PORT")
	if port == "" {
		port = "8443"
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local liveness probe only
	}}
	resp, err := c.Get("https://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
