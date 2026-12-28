# Step-CA Web UI

A small, fully dockerized HTTPS web interface for an existing
[step-ca](https://smallstep.com/docs/step-ca/) installation.

![Issued certificates](docs/screenshot-certs.png)

- **HTTPS only, on a port you choose.** On start-up the UI obtains its own
  certificate from *your* step-ca (JWK provisioner) with the `step` CLI, renews
  it in the background once two thirds of its lifetime have passed, and swaps it
  in without a restart.
- **Login with hashed passwords.** Accounts live in `/data/users.json` as
  Argon2id hashes (PHC format); plaintext passwords are never written to disk.
  Sessions are server-side, cookies are `Secure; HttpOnly; SameSite=Strict`,
  every POST is CSRF-checked, and repeated failures lock the username and the
  client IP out for a while.
- **List of issued certificates.** Read straight from step-ca's database
  (read-only), with status (valid / expired / revoked), SANs, provisioner,
  search, a detail page and PEM download.
- **Certificate requests with approval.** Users paste a CSR (the key stays on
  their machine). An administrator reviews the subject, SANs and key, then
  approves it (the UI sends it to step-ca with `step ca sign`) or rejects it
  with a reason. If the CA refuses (policy, maximum duration…), the request
  stays pending and shows the CA's error.
- **Renewal.** Any certificate issued through a request can be renewed: the
  same CSR is re-signed with a new validity period after approval, optionally
  revoking the old certificate as *superseded*. Certificates issued outside the
  UI are renewed with `step ca renew` where their key lives.
- **Revocation.** Administrators can revoke any certificate in the CA's
  database, with an RFC 5280 reason code and note, after an explicit
  confirmation.
- **Public CA certificates.** `/ca` (no sign-in) shows the root and
  intermediate certificates with SHA-256 fingerprints and a ready-made
  `step ca bootstrap` command, and offers them as `.crt` (PEM) and `.der`
  downloads plus `chain.pem`: `/ca/root.crt`, `/ca/root.der`,
  `/ca/intermediate.crt`, `/ca/intermediate.der`, `/ca/chain.pem`.
- **CA settings** (admins only, through step-ca's admin API):
  - *Provisioners*: list all; add JWK, ACME, OIDC and X5C provisioners; edit
    X.509 durations (min/default/max), renewal (disable, allow after expiry),
    force-CN and the X.509 template; remove (typing the name to confirm). The
    provisioner the UI itself uses cannot be removed.
  - *CA admins*: list, add, promote/demote super admin, remove.
  - *Issuance policy*: CA-wide X.509 allow/deny lists (DNS, IP, email, URI,
    CN) and wildcard names. The CA refuses changes that would lock out its
    admins.
  - *Configuration*: read-only view of `ca.json` with secrets redacted.
- **Roles.** `admin` (approve, reject, revoke, audit log) and `requester`
  (submit requests, follow and renew their own, view the certificate list).
- **Audit log.** Logins, failures, lockouts, logouts, password changes, user
  changes, request submissions, approvals, rejections, signing errors,
  revocations, denied admin actions, certificate downloads, rejected CSRF requests and the UI's own
  certificate issuance/renewal are appended as JSON lines to `/data/audit.log`,
  mirrored to the container log, and shown on the *Audit log* page.

## Quick start (existing step-ca)

**Full setup guide: [docs/CONFIGURATION.md](docs/CONFIGURATION.md)**: what
your CA must provide, deployments for a CA on the same host, in Docker or on
another machine (SQL database), every environment variable and volume, and
troubleshooting.

In short, the UI needs from your step-ca: a URL the container can reach under
one of the CA's `dnsNames`; the root certificate or its fingerprint; a JWK
provisioner and its password (for the UI's own certificate, signing and
revoking); read access to the CA database (Badger/BBolt directory mounted
read-only, or a read-only MySQL/PostgreSQL account); and, only for the CA
settings pages, `"enableAdmin": true` plus a CA admin.

1. Create a dedicated JWK provisioner for the UI (recommended):

   ```sh
   step ca provisioner add webui --type JWK --create
   ```

2. Configure:

   ```sh
   cd Step-CA-WebUI
   cp .env.example .env            # edit: port, names, CA URL, provisioner, STEPPATH_HOST …
   mkdir -p secrets
   printf '%s' 'the-webui-provisioner-password' > secrets/step_provisioner_password
   printf '%s' 'a-long-admin-password'          > secrets/webui_admin_password
   chmod 600 secrets/*             # readable by WEBUI_UID (see the guide)
   ```

   `secrets/webui_admin_password` is read only when no account exists yet; it is
   hashed immediately. You can delete its content after the first start.

3. Start it:

   ```sh
   docker compose up -d --build                                # CA files on this host
   docker compose -f docker-compose.remote.yml up -d --build   # remote CA with a SQL database
   docker compose logs -f webui
   ```

   Then open `https://<WEBUI_TLS_CN>:<WEBUI_PORT>/`. Your browser must trust your
   step-ca root (`step certificate install $(step path)/certs/root_ca.crt`).

### CA settings (remote management)

The CA settings pages use step-ca's admin API (`"enableAdmin": true` in
`ca.json`). The UI signs in as `STEP_ADMIN_SUBJECT` (default `step`) through
`STEP_ADMIN_PROVISIONER` (default: `STEP_PROVISIONER`) and caches a 24-hour
admin certificate. The open-source step-ca does not offer ACME EAB keys or
per-provisioner policies through that API; `ca.json`-only settings are shown
read-only. Set `WEBUI_DISABLE_CA_SETTINGS=true` to hide the pages. Details in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#25-remote-management-optional-for-the-ca-settings-pages).

Known step-ca 0.30 quirk: right after a super admin is added or promoted, the
CA may refuse to remove or demote it ("last super admin") until step-ca is
restarted. The UI says so when it happens.

### Managing users

```sh
docker compose exec webui webui user list
docker compose exec -T webui webui user add alice requester <<< 'a-long-password-here'
docker compose exec -T webui webui user add bob             <<< 'another-long-password'   # admin
docker compose exec webui webui user role alice admin
docker compose exec -T webui webui user passwd alice <<< 'a-new-long-password'
docker compose exec webui webui user delete alice
```

The role defaults to `admin`; accounts created before roles existed are
admins. Passwords need at least 12 characters. Users can change their own password on
the *Account* page; that signs out their other sessions. CLI changes are picked
up by the running server and are audit-logged.

## Development and tests

```sh
go test ./...                    # unit tests (users, sessions, CSRF, lockout, badger reader)
scripts/integration-test.sh      # builds the image, starts a real step-ca container + the UI,
                                 # runs test/integration against them, tears down
```

The integration tests check that the UI serves HTTPS with a certificate issued
by the test CA, that login works and only an Argon2id hash is stored, that a
certificate issued and revoked directly with `step` shows up with its status
and provisioner, that the PEM download works, that security events reach
the audit log, and the full request workflow: a requester submits a CSR, cannot
approve it, an admin approves it, the downloaded chain verifies against the CA
root with the requested validity, a renewal re-issues it and revokes the old
certificate, an admin revokes the new one, and a request the CA refuses stays
pending and can be rejected. They also check that the public `/ca` downloads
are byte-identical to step-ca's own root and intermediate and that the shown
fingerprint matches `step certificate fingerprint`. The test CA runs with remote
management on, and the settings tests create, edit and remove provisioners,
add, promote and remove a CA admin, set a deny policy and check that step-ca
then refuses that name, and read the configuration page, each time checking
the result in step-ca itself. `KEEP_STACK=1` leaves the stack running
(`https://localhost:18443`, user `admin`, password in `test/fixtures/`).

Offline builds: run `go mod vendor` first; the Dockerfile uses `./vendor` when present.

## Releases

Versions are `MAJOR.MINOR.PATCH` numbers, listed in [CHANGELOG.md](CHANGELOG.md).
The running version is in the page footer after sign-in and in
`docker compose exec webui webui version`. An image you build yourself says
`(source build)`; a published one names its git commit.

To run a published image (linux/amd64) instead of building one, set
`WEBUI_IMAGE=ghcr.io/baalsmn/step-ca-webui:0.1.0` in `.env`, then:

```sh
docker compose pull && docker compose up -d --no-build
```

To publish a release, open a pull request that changes the number in
`internal/version/VERSION` and moves the *Unreleased* entries in `CHANGELOG.md`
under a `## X.Y.Z - YYYY-MM-DD` heading. Merging it to `main` runs the tests,
then publishes the image, the `vX.Y.Z` tag and the GitHub release. Other merges
publish nothing.

## Limitations

- Signing and revocation use the configured JWK provisioner, so the CA's
  provisioner policies apply to everything the UI issues. The UI cannot
  generate private keys for users (by design).
- No user management in the UI yet (use the `webui user` CLI).
- Only X.509 certificates are listed (not SSH certificates).
- Sessions are in memory, so a restart signs everyone out.
