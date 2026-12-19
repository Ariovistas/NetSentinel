# Security

NetSentinel is a passive tool. It reads log files that Zeek or Suricata already wrote; it never opens a capture
interface, scans, probes or connects to any host it analyses. Only analyse networks you own or are authorised to
monitor.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |
| 0.1.0b1 | no |

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" (private security
advisories) on this repository, not in a public issue. Include the version, how to reproduce it and the impact
you expect. You should get an answer within a week.

## How NetSentinel protects what it holds

- **Network exposure:** `serve` binds to `127.0.0.1` and refuses another address without `--allow-remote`. There is
  no built-in TLS; put a reverse proxy with TLS in front before exposing it. The Compose file publishes on
  loopback only.
- **Accounts:** scrypt password hashes with per-user salts; `HttpOnly`, `SameSite=Strict` session cookies;
  an `X-CSRF-Token` header on every state-changing cookie request; five failed logins within five minutes
  lock that username for the window; sessions can be revoked per user.
- **Tokens:** API and sensor tokens are stored as SHA-256 hashes and shown once. Sensor tokens can only reach
  `/v1/sensor/*`. Enrollment codes are single-use and expire.
- **Console:** strict Content Security Policy with no inline script or style, `frame-ancestors 'none'`,
  `nosniff`, `no-referrer`. Log values are rendered as text, never as HTML.
- **Data minimisation:** only allowlisted fields are stored; payloads, secrets and certificate bodies never are.
  DNS and TLS names can be withheld at ingest. Exports are redacted by default and only admins can make an
  unredacted one.
- **Integrity:** idempotent batches with digests, model artifacts as JSON with SHA-256 (no pickle), backups with
  a checksum manifest that is verified before any restore, an audit log of administrative and review actions.
- **Container:** non-root user, works with a read-only root filesystem, all capabilities dropped,
  `no-new-privileges`.

## Known limits

- SQLite is not encrypted at rest; use disk encryption for the data volume.
- No single sign-on or multi-factor authentication.
- A compromised sensor host can send false records; they stay attributed to that sensor and can be revoked.

`credentials.json` in a workspace holds live tokens: keep it out of version control (the `.gitignore` already
excludes `.netsentinel*`). Every password and token in this repository's tests and docs is a test value.
See also [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
