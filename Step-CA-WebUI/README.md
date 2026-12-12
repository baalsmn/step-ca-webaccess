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
- **Roles.** `admin` (approve, reject, revoke, audit log) and `requester`
  (submit requests, follow and renew their own, view the certificate list).
- **Audit log.** Logins, failures, lockouts, logouts, password changes, user
  changes, request submissions, approvals, rejections, signing errors,
  revocations, denied admin actions, certificate downloads, rejected CSRF requests and the UI's own
  certificate issuance/renewal are appended as JSON lines to `/data/audit.log`,
  mirrored to the container log, and shown on the *Audit log* page.

## Quick start (existing step-ca)

1. Create a dedicated JWK provisioner for the UI's certificate (recommended):

   ```sh
   step ca provisioner add webui --type JWK --create
   ```

2. Configure:

   ```sh
   cd Step-CA-WebUI
   cp .env.example .env            # edit: port, names, CA URL, STEPPATH_HOST …
   mkdir -p secrets
   printf '%s' 'the-webui-provisioner-password' > secrets/step_provisioner_password
   printf '%s' 'a-long-admin-password'          > secrets/webui_admin_password
   chmod 600 secrets/*
   ```

   `secrets/webui_admin_password` is read only when no account exists yet; it is
   hashed immediately. You can delete its content after the first start. If you
   leave the file out entirely (remove `WEBUI_ADMIN_PASSWORD_FILE`), a random
   password is generated and printed once in `docker compose logs`.

3. Start it:

   ```sh
   docker compose up -d --build
   docker compose logs -f webui
   ```

   Then open `https://<WEBUI_TLS_CN>:<WEBUI_PORT>/`. Your browser must trust your
   step-ca root (`step certificate install $(step path)/certs/root_ca.crt`).

### What the container needs from step-ca

| Mount / setting | Purpose |
| --- | --- |
| `$STEPPATH/db` → `/stepca/db` (read-only) | The certificate list. Badger/BBolt are locked by the running CA, so the UI copies the directory to a private temp snapshot and reads the copy. The CA's files are never opened for writing. |
| `$STEPPATH/certs/root_ca.crt` → `/stepca/root_ca.crt` (read-only) | Trust anchor when talking to the CA. Alternatively set `STEP_FINGERPRINT` and the root is downloaded. |
| `STEP_CA_URL`, `STEP_PROVISIONER`, provisioner password secret | Issue the UI's HTTPS certificate. |
| `WEBUI_UID`/`WEBUI_GID` | Must be able to read the db files (`stat -c '%u:%g' $STEPPATH/db`). The official step-ca image uses 1000. |

If step-ca runs in Docker with a named volume, point the mounts at that volume
instead (see `docker-compose.test.yml` for an example). For `mysql` or
`postgresql` backends set `STEPCA_DB_TYPE` and `STEPCA_DB_DATASOURCE` to the DSN
(use a read-only database account) and drop the db mount.

### Configuration reference

| Variable | Default | |
| --- | --- | --- |
| `WEBUI_PORT` | `8443` | HTTPS listen port |
| `WEBUI_TLS_CN` / `WEBUI_TLS_SANS` | `localhost` / – | Names on the UI certificate (comma separated SANs, DNS names or IPs) |
| `WEBUI_TLS_NOT_AFTER` | CA default | e.g. `720h` |
| `WEBUI_TLS_CHECK_INTERVAL` | `10m` | How often renewal is checked |
| `WEBUI_ADMIN_USER` | `admin` | First account's name |
| `WEBUI_ADMIN_PASSWORD_FILE` / `WEBUI_ADMIN_PASSWORD_HASH` | – | First account's password (file) or ready-made hash (`webui hash-password`) |
| `STEP_CA_URL` | `https://step-ca:9000` | |
| `WEBUI_PUBLIC_CA_URL` | `STEP_CA_URL` | CA URL shown to clients on `/ca` |
| `STEP_ROOT` / `STEP_FINGERPRINT` | – | One is required |
| `STEP_PROVISIONER` / `STEP_PROVISIONER_PASSWORD_FILE` | – | Required |
| `STEPCA_DB_TYPE` | `badgerv2` | `badgerv2`, `badger`, `bbolt`, `mysql`, `postgresql` (as `db.type` in `ca.json`) |
| `STEPCA_DB_DATASOURCE` | `/stepca/db` | Directory, file or DSN |
| `STEPCA_DB_NAME` | `step` | SQL database name |
| `WEBUI_CERT_CACHE_TTL` | `30s` | How long a database read is reused |
| `WEBUI_REQUIRE_SEPARATE_APPROVER` | `false` | `true`: an admin cannot approve their own request (four-eyes) |
| `WEBUI_MAX_CERT_VALIDITY` | `8760h` | Longest validity a request may ask for (the CA's own limits still apply) |
| `WEBUI_SESSION_IDLE` / `WEBUI_SESSION_MAX` | `30m` / `8h` | Session timeouts |
| `WEBUI_LOGIN_MAX_FAILURES` / `WEBUI_LOGIN_FAILURE_WINDOW` / `WEBUI_LOGIN_LOCKOUT` | `5` / `15m` / `15m` | Brute-force protection |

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
fingerprint matches `step certificate fingerprint`. `KEEP_STACK=1` leaves the stack running
(`https://localhost:18443`, user `admin`, password in `test/fixtures/`).

Offline builds: run `go mod vendor` first; the Dockerfile uses `./vendor` when present.

## Limitations

- Signing and revocation use the configured JWK provisioner, so the CA's
  provisioner policies apply to everything the UI issues. The UI cannot
  generate private keys for users (by design).
- No user management in the UI yet (use the `webui user` CLI).
- Only X.509 certificates are listed (not SSH certificates).
- Sessions are in memory, so a restart signs everyone out.
