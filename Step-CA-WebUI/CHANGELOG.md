# Changelog

Notable changes to Step-CA Web UI. Versions follow
[Semantic Versioning](https://semver.org/). While the version starts with 0, a
minor release (0.1 to 0.2) may need changes to your `.env` or compose file;
such changes are listed here.

## Unreleased

## 0.1.0 - 2026-12-28

First numbered release.

- HTTPS on a configurable port, with a certificate from your own step-ca that
  is renewed in the background.
- Accounts with Argon2id-hashed passwords, `admin` and `requester` roles, and
  lockout after repeated failures.
- List, search and download of the certificates in step-ca's database (Badger,
  BBolt, MySQL, PostgreSQL).
- Certificate requests with approval, renewal and revocation.
- Public page with the CA's root and intermediate certificates.
- CA settings through step-ca's admin API: provisioners, admins and policy.
- Audit log of security events.
- The version is shown in the page footer after sign-in, by `webui version`,
  and in the container log and audit log at start-up.
