# Configuring Step-CA Web UI for your own step-ca

This guide explains how to connect the web UI to a step-ca you already run:
what the CA must provide, which deployment fits your setup, and every setting
the container understands. Nothing in the UI is tied to a particular host
name, path or provisioner name; everything below is set through `.env` and
the compose file.

- [1. What the UI needs from step-ca](#1-what-the-ui-needs-from-step-ca)
- [2. Prepare the CA](#2-prepare-the-ca)
- [3. Pick a deployment](#3-pick-a-deployment)
- [4. Environment variable reference](#4-environment-variable-reference)
- [5. Volumes, secrets and files](#5-volumes-secrets-and-files)
- [6. Check that it works](#6-check-that-it-works)
- [7. Troubleshooting](#7-troubleshooting)

## 1. What the UI needs from step-ca

| Requirement | Needed for | Required? |
| --- | --- | --- |
| The CA's URL, reachable from the container, under a name in the CA's `dnsNames` | Everything | Yes |
| The CA's root certificate (`root_ca.crt`) **or** its SHA-256 fingerprint | Trusting the CA | Yes, one of them |
| A **JWK provisioner** and its password | The UI's own HTTPS certificate, signing approved CSRs (`step ca sign`), revoking (`step ca revoke` with a provisioner token) | Yes |
| Read access to the CA's **database** | The certificate list, detail pages and PEM downloads, revocation status | Yes (the list is the UI's main page) |
| Remote management (`"enableAdmin": true`) and a CA admin | The *CA settings* pages: provisioners, CA admins, issuance policy | Only for those pages |
| `ca.json`, read-only | The read-only *Configuration* page | No |

The UI never needs the CA's private keys, its `secrets/` directory or write
access to anything of the CA's.

### What the open-source step-ca does not offer

Through the admin API the open-source step-ca refuses ACME External Account
Binding keys and per-provisioner or per-ACME-account policies ("only available
in Certificate Manager"). The UI shows the CA's answer when that happens. The
CA-wide issuance policy works. Settings that exist only in `ca.json` (listen
address, DNS names, database, TLS, CRL, KMS, global claims) are shown
read-only; change them on the CA host and restart step-ca.

## 2. Prepare the CA

Run these on a machine where the `step` CLI is bootstrapped to your CA
(`step ca bootstrap --ca-url … --fingerprint …`).

### 2.1 Find the URL and check its name

The host name in `STEP_CA_URL` must be one of the names on the CA's TLS
certificate, otherwise `step` refuses the connection
("certificate is valid for …, not …"). The names are in `ca.json`:

```sh
jq .dnsNames "$(step path)/config/ca.json"     # on the CA host
```

Use one of these names in `STEP_CA_URL`. If that name does not resolve inside
a container (for example because it exists only in the host's `/etc/hosts`),
set `STEP_CA_HOST_ALIAS` to it and the compose file maps it to the Docker host.
The alternative is to add a name the container can reach (such as
`host.docker.internal` or the CA's container name) to `dnsNames` and restart
step-ca.

### 2.2 Root certificate or fingerprint

Either mount `root_ca.crt` (default: `$STEPPATH_HOST/certs/root_ca.crt`) or set
`STEP_FINGERPRINT` and let the UI download the root on first start:

```sh
step certificate fingerprint "$(step path)/certs/root_ca.crt"
```

When both are configured, the mounted file wins. If the mounted file is missing
(Docker then creates an empty directory in its place), the UI falls back to the
fingerprint.

### 2.3 A JWK provisioner for the UI

A dedicated provisioner is best, so its policy and durations apply only to what
the UI issues:

```sh
step ca provisioner add webui --type JWK --create
# with remote management on, add the admin flags:
#   --admin-subject step --admin-provisioner <your admin provisioner>
```

Put its password into `secrets/step_provisioner_password` and its name into
`STEP_PROVISIONER`. You can also reuse an existing JWK provisioner; list them
with `step ca provisioner list` (a CA initialised with
`--remote-management` or `DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT` often has one
called `Admin JWK`). The name must match exactly, spaces included.

What the provisioner's settings mean for the UI:

- **Renewal must be allowed** (`disableRenewal` false, the default). The UI
  renews its own certificate with `step ca renew` once two thirds of its
  lifetime have passed.
- **Durations.** Requests are signed with this provisioner, so its
  `maxTLSCertDuration` caps every validity. step-ca's default maximum is 24h;
  raise it if users should get longer certificates, for example:
  `step ca provisioner update webui --x509-max-dur 8760h --x509-default-dur 2160h`.
  `WEBUI_MAX_CERT_VALIDITY` is an additional cap on what a request may ask for.
- **Templates and policies** of the provisioner (and the CA-wide policy) apply
  to every certificate the UI issues. A request the CA refuses stays pending
  and shows the CA's error.
- Removing this provisioner from the UI's settings pages is blocked.

### 2.4 Database access

The certificate list is read straight from step-ca's database, read-only.
Use the database type from `ca.json` (`db.type`) as `STEPCA_DB_TYPE`.

| `db.type` | What to give the UI |
| --- | --- |
| `badgerv2` (default of `step ca init`), `badger` | The database directory (`db.dataSource`), mounted read-only. The CA holds a lock on it, so the UI copies the directory to a snapshot in its `/tmp` and reads the copy. `/tmp` is a tmpfs, so a large database uses that much memory while it is read (at most once per `WEBUI_CERT_CACHE_TTL`). |
| `bbolt` | The directory that holds the database file, mounted read-only, and `STEPCA_DB_DATASOURCE=/stepca/db/<file name>`. Also copied to a snapshot. |
| `postgresql`, `mysql` | No mount. `STEPCA_DB_DATASOURCE` is the DSN of a **read-only** account, `STEPCA_DB_NAME` the database name (`db.database` in `ca.json`, default `step`). |

For Badger and BBolt the container must be able to read the files. step-ca
creates them owner-only (`0600`, directories `0700`), so run the UI as the
files' owner: `stat -c '%u:%g' /path/to/db` and set `WEBUI_UID` / `WEBUI_GID`.
The official step-ca image uses 1000:1000, which is the default.

A read-only PostgreSQL account, for example:

```sql
CREATE ROLE webui_ro LOGIN PASSWORD '…';
GRANT USAGE ON SCHEMA public TO webui_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO webui_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE <step-ca's user> IN SCHEMA public GRANT SELECT ON TABLES TO webui_ro;
```

For MySQL: `GRANT SELECT ON <database>.* TO 'webui_ro'@'%';`.

If the database files are out of reach (a Badger or BBolt CA on another
machine), the UI cannot list certificates. Run the UI on the CA host in that
case.

### 2.5 Remote management (optional, for the CA settings pages)

The settings pages use step-ca's admin API. Turn it on with
`"enableAdmin": true` in the `authority` section of `ca.json` (for a new
Docker CA: `DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true`) and restart step-ca.
On that first start step-ca moves the provisioners from `ca.json` into its
database and creates the super admin `step` on the first JWK provisioner.

The UI signs in to the admin API as `STEP_ADMIN_SUBJECT` (default `step`),
through the JWK provisioner `STEP_ADMIN_PROVISIONER` (default: the UI's own
`STEP_PROVISIONER`) with that provisioner's password (default: the UI
provisioner's password; set `STEP_ADMIN_PASSWORD_SECRET` when it differs). List
the admins with `step ca admin list`. Managing CA admins and the policy needs a
super admin. The UI caches a 24-hour admin certificate, so the certificate list
shows one certificate for the admin subject per day.

Without remote management, set `WEBUI_DISABLE_CA_SETTINGS=true` to hide the
pages (otherwise they explain how to turn it on).

## 3. Pick a deployment

Every deployment needs these two files next to the compose file:

```sh
cd Step-CA-WebUI
mkdir -p secrets
printf '%s' 'the-JWK-provisioner-password' > secrets/step_provisioner_password
printf '%s' 'a-long-admin-password'        > secrets/webui_admin_password   # first UI account, ≥ 12 characters
chmod 600 secrets/*
cp .env.example .env
```

`secrets/webui_admin_password` is read only while no UI account exists, and is
hashed immediately (Argon2id); you can empty it after the first start. The
secret files must be readable by the UI's user (`WEBUI_UID`); with
`chmod 600`, own them by that uid or use `chmod 644` on a host only you use.

Then pick the case that matches your CA.

### A. step-ca installed on the same host (package or binary)

The CA's files are in its `$STEPPATH`, for example `/etc/step-ca` or
`~/.step`.

```dotenv
WEBUI_PORT=8443
WEBUI_TLS_CN=ca-ui.example.lan
WEBUI_TLS_SANS=ca-ui.example.lan,192.168.1.10
STEP_CA_URL=https://ca.example.lan:9000
STEP_CA_HOST_ALIAS=ca.example.lan      # if ca.example.lan does not resolve in containers
STEP_PROVISIONER=webui
STEPPATH_HOST=/etc/step-ca
STEPCA_DB_TYPE=badgerv2
WEBUI_UID=1000                         # stat -c '%u:%g' /etc/step-ca/db
WEBUI_GID=1000
```

If `db.dataSource` in `ca.json` is not `$STEPPATH/db`, also set
`STEPCA_DB_HOST` to it (likewise `STEPCA_ROOT_HOST` and `STEPCA_CONFIG_HOST`
for the root certificate and `ca.json`).

```sh
docker compose up -d --build
```

### B. step-ca in Docker on the same host

Point `STEPPATH_HOST` at the directory that is mounted at `/home/step` in the
CA container. With a bind mount that is the host directory; with a named
volume it is the volume's mount point:

```sh
docker volume inspect -f '{{ .Mountpoint }}' <step-ca volume>   # e.g. /var/lib/docker/volumes/step_ca/_data
```

```dotenv
STEPPATH_HOST=/var/lib/docker/volumes/step_ca/_data
STEPCA_DB_TYPE=badgerv2
```

For `STEP_CA_URL` there are two options:

- **Published port.** If the CA publishes its port on the host, use one of its
  `dnsNames` and `STEP_CA_HOST_ALIAS` set to that name, for example
  `STEP_CA_URL=https://ca.example.lan:9000` and
  `STEP_CA_HOST_ALIAS=ca.example.lan`.
- **Shared Docker network.** Attach the UI to the CA's network and use the CA's
  container or service name (it must be in the CA's `dnsNames`, e.g.
  `DOCKER_STEPCA_INIT_DNS_NAMES=step-ca,ca.example.lan`). Create
  `docker-compose.override.yml` next to `docker-compose.yml`; Compose reads it
  automatically:

  ```yaml
  services:
    webui:
      networks: [default, stepca]
  networks:
    stepca:
      external: true
      name: <the CA's network, see docker network ls>
  ```

  and set `STEP_CA_URL=https://step-ca:9000`.

`docker-compose.test.yml` shows a complete stack where the CA and the UI share
one compose project and the UI mounts the CA's volume read-only.

### C. step-ca on another machine, with PostgreSQL or MySQL

Nothing can be mounted from the CA host, so use `docker-compose.remote.yml`:
the root certificate is downloaded and checked against the fingerprint, and
certificates are read from the CA's SQL database with a read-only account.

```dotenv
WEBUI_PORT=8443
WEBUI_TLS_CN=ca-ui.example.lan
STEP_CA_URL=https://ca.example.lan:9000
STEP_FINGERPRINT=5df7e1d42bc3a42570ad9ac42fe3a0e96aebef2fd85ef7682100f8db3d6e9f04
STEP_PROVISIONER=webui
STEPCA_DB_TYPE=postgresql
STEPCA_DB_DATASOURCE=postgresql://webui_ro:password@db.example.lan:5432/
STEPCA_DB_NAME=stepca
```

```sh
docker compose -f docker-compose.remote.yml up -d --build
```

The *Configuration* page then says that `ca.json` is not mounted; the other
settings pages work through the admin API.

### D. step-ca on another machine, with Badger or BBolt

The certificate list needs the database files, which only the CA host has.
Run the UI on the CA host (case A or B).

## 4. Environment variable reference

Put these in `.env`. "Compose" variables are used by the compose file itself;
the others are passed to the container. An empty value means the default.

### Web UI

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `WEBUI_PORT` | `8443` | no | HTTPS port, inside the container and published on the host |
| `WEBUI_BIND` (compose) | `0.0.0.0` | no | Host interface to publish on; `127.0.0.1` keeps it local |
| `WEBUI_TLS_CN` | `localhost` | yes, in practice | Common name of the UI's certificate; browse to this name |
| `WEBUI_TLS_SANS` | – | no | More names on the certificate, comma separated, DNS names or IP addresses |
| `WEBUI_TLS_NOT_AFTER` | provisioner default | no | Lifetime of the UI's certificate, e.g. `720h` (within the provisioner's maximum) |
| `WEBUI_TLS_CHECK_INTERVAL` | `10m` | no | How often the UI checks whether its certificate needs renewal |
| `WEBUI_IMAGE` (compose) | `step-ca-webui:local` | no | Image to run; set it to a published release such as `ghcr.io/baalsmn/step-ca-webui:0.1.0` to run that instead of building (see "Releases" in the README) |
| `WEBUI_UID` / `WEBUI_GID` (compose) | `1000` / `1000` | no | User the container runs as; must be able to read the database files and secrets |
| `WEBUI_ADMIN_USER` | `admin` | no | Name of the first account, created when no account exists |
| `WEBUI_ADMIN_PASSWORD_SECRET` (compose) | `./secrets/webui_admin_password` | yes (file must exist) | Host file with the first account's password |
| `WEBUI_ADMIN_PASSWORD_HASH` | – | no | Ready-made Argon2id hash for the first account (`docker compose run --rm -T webui hash-password`); wins over the password file |

### step-ca connection

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `STEP_CA_URL` | – | yes | The CA's URL as the container reaches it; the host must be in the CA's `dnsNames` |
| `STEP_CA_HOST_ALIAS` (compose) | `host.docker.internal` | no | Name that is mapped to the Docker host inside the container |
| `WEBUI_PUBLIC_CA_URL` | `STEP_CA_URL` | no | CA URL shown to clients on `/ca` and in the `step ca bootstrap` command |
| `STEP_FINGERPRINT` | – | when no root file is mounted | SHA-256 fingerprint of the root; the root is downloaded and checked against it |
| `STEP_PROVISIONER` | – | yes | Name of the JWK provisioner the UI uses |
| `STEP_PROVISIONER_PASSWORD_SECRET` (compose) | `./secrets/step_provisioner_password` | yes (file must exist) | Host file with that provisioner's password |

### step-ca files (`docker-compose.yml`)

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `STEPPATH_HOST` (compose) | – | yes | step-ca's `$STEPPATH` on the host |
| `STEPCA_DB_HOST` (compose) | `$STEPPATH_HOST/db` | no | Database directory on the host (Badger) or the directory holding the BBolt file |
| `STEPCA_ROOT_HOST` (compose) | `$STEPPATH_HOST/certs/root_ca.crt` | no | Root certificate on the host |
| `STEPCA_CONFIG_HOST` (compose) | `$STEPPATH_HOST/config/ca.json` | no | `ca.json` on the host, for the Configuration page |

### step-ca database

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `STEPCA_DB_TYPE` | `badgerv2` | yes if not Badger v2 | `badgerv2`, `badger`, `badgerv1`, `bbolt`, `mysql` or `postgresql`, as `db.type` in `ca.json` |
| `STEPCA_DB_DATASOURCE` | `/stepca/db` | for bbolt and SQL | Path inside the container (Badger directory, BBolt file) or the SQL DSN |
| `STEPCA_DB_NAME` | `step` | no | SQL database name (`db.database` in `ca.json`) |
| `WEBUI_CERT_CACHE_TTL` | `30s` | no | How long one database read is reused |

### CA settings pages

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `STEP_ADMIN_SUBJECT` | `step` | no | CA admin the UI acts as |
| `STEP_ADMIN_PROVISIONER` | `STEP_PROVISIONER` | no | JWK provisioner that admin belongs to |
| `STEP_ADMIN_PASSWORD_SECRET` (compose) | the provisioner password file | no | Host file with the admin provisioner's password |
| `WEBUI_DISABLE_CA_SETTINGS` | `false` | no | `true` hides the CA settings pages |

### Requests, sessions and sign-in

| Variable | Default | Meaning |
| --- | --- | --- |
| `WEBUI_REQUIRE_SEPARATE_APPROVER` | `false` | `true`: an admin cannot approve their own request |
| `WEBUI_MAX_CERT_VALIDITY` | `8760h` | Longest validity a request may ask for (the provisioner's maximum still applies) |
| `WEBUI_SESSION_IDLE` / `WEBUI_SESSION_MAX` | `30m` / `8h` | Idle and absolute session timeouts |
| `WEBUI_LOGIN_MAX_FAILURES` | `5` | Failed sign-ins before a lockout |
| `WEBUI_LOGIN_FAILURE_WINDOW` | `15m` | Window in which failures are counted |
| `WEBUI_LOGIN_LOCKOUT` | `15m` | How long the user name and client IP are locked out |

Durations use Go syntax: `90s`, `30m`, `8h`, `720h`.

### Set inside the container

The compose files set these to match their mounts; change them only if you
write your own compose file.

| Variable | Set to | Meaning |
| --- | --- | --- |
| `STEP_ROOT` | `/stepca/root_ca.crt` | Path of the root certificate |
| `STEPCA_CONFIG` | `/stepca/ca.json` | Path of `ca.json` |
| `STEP_PROVISIONER_PASSWORD_FILE` | `/run/secrets/step_provisioner_password` | Provisioner password file |
| `STEP_ADMIN_PASSWORD_FILE` | `/run/secrets/step_admin_password` | Admin provisioner password file |
| `WEBUI_ADMIN_PASSWORD_FILE` | `/run/secrets/webui_admin_password` | First account's password file; leave it out to have a random password printed once in the log |
| `WEBUI_DATA_DIR` | `/data` (image) | Where the UI keeps its state |
| `STEPPATH` | `/data/tls/step` (image) | The `step` CLI's own directory |
| `STEP_BINARY` | `step` | The `step` CLI to run |

## 5. Volumes, secrets and files

| Path in the container | Source | Mode | Contents |
| --- | --- | --- | --- |
| `/data` | named volume `webui-data` | read-write | `users.json` (Argon2id hashes only), `requests.json`, `audit.log`, the UI's certificate and key (`tls/`), the cached admin certificate. Back this up. |
| `/stepca/db` | `STEPCA_DB_HOST` | read-only | step-ca's Badger/BBolt database |
| `/stepca/root_ca.crt` | `STEPCA_ROOT_HOST` | read-only | Root certificate |
| `/stepca/ca.json` | `STEPCA_CONFIG_HOST` | read-only | Shown on the Configuration page, secrets redacted |
| `/run/secrets/step_provisioner_password` | `STEP_PROVISIONER_PASSWORD_SECRET` | secret | JWK provisioner password |
| `/run/secrets/step_admin_password` | `STEP_ADMIN_PASSWORD_SECRET` | secret | Admin provisioner password |
| `/run/secrets/webui_admin_password` | `WEBUI_ADMIN_PASSWORD_SECRET` | secret | First UI account's password |
| `/tmp` | tmpfs | read-write | Database snapshots while they are read |

The container's root filesystem is read-only, all capabilities are dropped and
`no-new-privileges` is set.

## 6. Check that it works

```sh
docker compose logs -f webui
```

A good start logs `tls.issue` (the UI got its certificate from your CA) and
`serving HTTPS on :<port>`. Then:

1. Open `https://<WEBUI_TLS_CN>:<WEBUI_PORT>/ca`. The root fingerprint shown
   must match `step certificate fingerprint root_ca.crt`. Your browser trusts
   the page once it trusts the root
   (`step certificate install root_ca.crt`).
2. Sign in. The certificate list should contain the UI's own certificate.
3. As admin, open *CA settings > Provisioners* (if remote management is on).
4. Submit a CSR on *Requests > New* and approve it; the certificate comes from
   `STEP_PROVISIONER`.

Every start, sign-in, approval, revocation and CA setting change is recorded in
`/data/audit.log` and on the *Audit log* page.

## 7. Troubleshooting

| Message | Cause and fix |
| --- | --- |
| `invalid value '<name>' for flag '--provisioner'` | No provisioner with that name. Check `step ca provisioner list` and copy the name exactly into `STEP_PROVISIONER`. |
| `certificate is valid for …, not …` | The host in `STEP_CA_URL` is not in the CA's `dnsNames`. Use a listed name (with `STEP_CA_HOST_ALIAS`) or add the name to `dnsNames`. |
| `no such host` / `connection refused` | The container cannot reach the CA. Check the name (`STEP_CA_HOST_ALIAS`, shared network), the port and the firewall. |
| `root certificate … (mount root_ca.crt there or set STEP_FINGERPRINT)` | The root file is missing at `STEPCA_ROOT_HOST`; fix the path or set `STEP_FINGERPRINT`. |
| `step-ca database "/stepca/db": … no such file` (at start) | Wrong `STEPCA_DB_HOST` or `STEPCA_DB_DATASOURCE`. |
| `snapshot step-ca database: … permission denied` (certificate list) | `WEBUI_UID`/`WEBUI_GID` cannot read the database files; set them to the owner (`stat -c '%u:%g'`). |
| `open step-ca database: …` with SQL | Wrong DSN, database name or grants. |
| `remote management is not enabled on this CA` | Set `"enableAdmin": true` and restart step-ca, or `WEBUI_DISABLE_CA_SETTINGS=true`. |
| The CA refuses a request ("requested duration … is more than the authorized maximum") | Raise the provisioner's maximum duration or ask for a shorter validity. |
| `… only available in Certificate Manager` | A feature the open-source step-ca does not offer (see section 1). |
| `WEBUI_ADMIN_PASSWORD_FILE: …` at start | The first account's password file is missing or shorter than 12 characters. |
