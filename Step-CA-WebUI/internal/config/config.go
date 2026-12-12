// Package config loads the web UI configuration from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. All values come from the environment so
// the container can be configured from docker-compose alone.
type Config struct {
	// Listen address of the HTTPS server, e.g. ":8443".
	ListenAddr string
	// DataDir holds users.json, audit.log and the TLS certificate.
	DataDir string

	// AdminUser / AdminPasswordFile / AdminPasswordHash bootstrap the first
	// account when the user store is empty. Only the hash is ever stored.
	AdminUser         string
	AdminPasswordFile string
	AdminPasswordHash string

	// Step CA connection.
	CAURL                   string
	PublicCAURL             string // CA URL as clients reach it, shown on /ca
	RootCertPath            string
	RootFingerprint         string
	Provisioner             string
	ProvisionerPasswordFile string
	StepBinary              string

	// CA admin API (settings pages).
	AdminSubject        string
	AdminProvisioner    string
	AdminPasswordFileCA string
	CAConfigPath        string
	DisableSettings     bool

	// TLS certificate of the web UI itself.
	TLSCommonName string
	TLSSANs       []string
	TLSNotAfter   string // optional, passed to `step ca certificate --not-after`
	TLSCheckEvery time.Duration

	// step-ca database (read only).
	DBType       string // badgerv2 (default), badger, badgerv1, bbolt, mysql, postgresql
	DBDataSource string // directory for badger/bbolt, DSN for SQL
	DBName       string // database name for SQL backends
	CacheTTL     time.Duration

	// Certificate requests.
	RequireSeparateApprover bool          // an admin may not approve their own request
	MaxValidity             time.Duration // upper bound for a requested validity

	// Session and login policy.
	SessionIdle     time.Duration
	SessionMax      time.Duration
	MaxFailures     int
	FailureWindow   time.Duration
	LockoutDuration time.Duration
}

// Load reads the configuration from the environment.
func Load() (*Config, error) {
	c := &Config{
		ListenAddr:              ":" + env("WEBUI_PORT", "8443"),
		DataDir:                 env("WEBUI_DATA_DIR", "/data"),
		AdminUser:               env("WEBUI_ADMIN_USER", "admin"),
		AdminPasswordFile:       os.Getenv("WEBUI_ADMIN_PASSWORD_FILE"),
		AdminPasswordHash:       os.Getenv("WEBUI_ADMIN_PASSWORD_HASH"),
		CAURL:                   env("STEP_CA_URL", "https://step-ca:9000"),
		PublicCAURL:             os.Getenv("WEBUI_PUBLIC_CA_URL"),
		RootCertPath:            os.Getenv("STEP_ROOT"),
		RootFingerprint:         os.Getenv("STEP_FINGERPRINT"),
		Provisioner:             os.Getenv("STEP_PROVISIONER"),
		ProvisionerPasswordFile: os.Getenv("STEP_PROVISIONER_PASSWORD_FILE"),
		StepBinary:              env("STEP_BINARY", "step"),
		AdminSubject:            env("STEP_ADMIN_SUBJECT", "step"),
		AdminProvisioner:        os.Getenv("STEP_ADMIN_PROVISIONER"),
		AdminPasswordFileCA:     os.Getenv("STEP_ADMIN_PASSWORD_FILE"),
		CAConfigPath:            env("STEPCA_CONFIG", "/stepca/ca.json"),
		TLSCommonName:           env("WEBUI_TLS_CN", "localhost"),
		TLSSANs:                 splitList(os.Getenv("WEBUI_TLS_SANS")),
		TLSNotAfter:             os.Getenv("WEBUI_TLS_NOT_AFTER"),
		DBType:                  strings.ToLower(env("STEPCA_DB_TYPE", "badgerv2")),
		DBDataSource:            env("STEPCA_DB_DATASOURCE", "/stepca/db"),
		DBName:                  env("STEPCA_DB_NAME", "step"),
		MaxFailures:             5,
	}
	var err error
	durations := []struct {
		dst  *time.Duration
		name string
		def  string
	}{
		{&c.TLSCheckEvery, "WEBUI_TLS_CHECK_INTERVAL", "10m"},
		{&c.MaxValidity, "WEBUI_MAX_CERT_VALIDITY", "8760h"},
		{&c.CacheTTL, "WEBUI_CERT_CACHE_TTL", "30s"},
		{&c.SessionIdle, "WEBUI_SESSION_IDLE", "30m"},
		{&c.SessionMax, "WEBUI_SESSION_MAX", "8h"},
		{&c.FailureWindow, "WEBUI_LOGIN_FAILURE_WINDOW", "15m"},
		{&c.LockoutDuration, "WEBUI_LOGIN_LOCKOUT", "15m"},
	}
	for _, d := range durations {
		if *d.dst, err = time.ParseDuration(env(d.name, d.def)); err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
	}
	if v := os.Getenv("WEBUI_LOGIN_MAX_FAILURES"); v != "" {
		if c.MaxFailures, err = strconv.Atoi(v); err != nil || c.MaxFailures < 1 {
			return nil, fmt.Errorf("WEBUI_LOGIN_MAX_FAILURES must be a positive integer")
		}
	}
	switch strings.ToLower(os.Getenv("WEBUI_REQUIRE_SEPARATE_APPROVER")) {
	case "1", "true", "yes":
		c.RequireSeparateApprover = true
	}
	if c.AdminProvisioner == "" {
		c.AdminProvisioner = c.Provisioner
	}
	if c.AdminPasswordFileCA == "" {
		c.AdminPasswordFileCA = c.ProvisionerPasswordFile
	}
	switch strings.ToLower(os.Getenv("WEBUI_DISABLE_CA_SETTINGS")) {
	case "1", "true", "yes":
		c.DisableSettings = true
	}
	if c.PublicCAURL == "" {
		c.PublicCAURL = c.CAURL
	}
	if c.RootCertPath == "" && c.RootFingerprint == "" {
		return nil, fmt.Errorf("set STEP_ROOT (path to root_ca.crt) or STEP_FINGERPRINT")
	}
	if c.Provisioner == "" || c.ProvisionerPasswordFile == "" {
		return nil, fmt.Errorf("STEP_PROVISIONER and STEP_PROVISIONER_PASSWORD_FILE are required to issue the web UI certificate")
	}
	return c, nil
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
