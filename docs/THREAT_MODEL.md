# Threat model

NetSentinel holds metadata about a network (who talked to whom, DNS names, TLS server names), so the data itself
is sensitive even though no payloads are kept. This is the short version of the plan's threat model, limited to
what this release builds.

| Asset | Threat | What NetSentinel does |
|---|---|---|
| Network metadata | Collected from a network nobody authorised | Every import and sensor belongs to a **scope** with an owner attestation. A `live` scope must list the interfaces it allows, and `GET /v1/sensor/capture-check` fails closed (wrong mode, expired scope, unlisted interface, revoked sensor) and audits every denial. The demo only uses documentation address ranges |
| DNS and TLS names | Kept longer or shared wider than needed | `init --withhold-names` drops them at ingest; exports are redacted by default (addresses pseudonymised per workspace, DNS/TLS names and raw details removed) and only an admin can make an unredacted one |
| Console sessions | Cookie theft, CSRF, guessing | `HttpOnly` + `SameSite=Strict` cookie, CSRF header on every state change, scrypt password hashes, five-failure lockout window, sessions revocable per user |
| Tokens | Leak from disk or logs | Stored as SHA-256 hashes, shown once; sensor tokens only reach `/v1/sensor/*`; enrollment codes are single-use and expire |
| Web console | Script injection from log content (a hostile DNS name) | All log values are inserted as text nodes, never HTML; strict CSP with no inline script or style; `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors 'none'` |
| Ingest path | Oversized or malformed input, path tricks in uploads | 4 MB body limit (48 MB for imports), 64 KB line limit, 500 records per batch, typed rejections (`malformed_json`, `invalid_ip`, `too_deep` and so on); uploaded file names are reduced to their base name and never touch the server's filesystem |
| Ledger | Replay or tampering by a sensor | Batches are idempotent by `(sensor, epoch, batch_id)` and digest; a changed batch under the same id is refused; the audit log records who did what |
| Models | Swapped or corrupted artifact | Artifacts are JSON (no pickle) with a SHA-256 checked on load |
| Backups | Silent corruption | Manifest with checksum, integrity check and row counts, verified before any restore |
| The host | Container escape, privilege | Non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, loopback publish by default |

## Not covered

* No TLS termination: run a reverse proxy in front for anything beyond loopback.
* No single sign-on, MFA or external secret store.
* SQLite is not encrypted at rest; use disk encryption.
* The collector trusts the files it tails; a sensor host that is already compromised can send false records
  (they stay labelled with that sensor).
