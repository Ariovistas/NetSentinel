# Changelog

All notable changes to NetSentinel. Versions follow [Semantic Versioning](https://semver.org/).

## 1.0.0 (2026-12-18)

Built out from the first beta toward the full design plan.

### Added
- **Collector** (`netsentinel collect`): tails Zeek JSON and Suricata EVE files into a SQLite spool, seals
  idempotent batches, retries with capped backoff and jitter, dead-letters rejected batches, sends heartbeats,
  and enrolls with a one-use code.
- **Scopes and enrollment:** owner attestation, scope modes, allowed interfaces, a fail-closed capture check with
  audited denials, single-use expiring enrollment codes, sensor revocation.
- **Five new rule families:** `beacon_periodicity`, `dns_tunnel`, `nxdomain_burst`, `tls_legacy`,
  `upload_volume`, with rarity filters so shared destinations (update CDNs, NTP) do not fire.
- **Feature worker:** per-host minute vectors (feature version `fv1`) recomputed from dirty windows with a data
  clock watermark and stale-skip handling for late data.
- **Isolation Forest lifecycle:** pure-Python forest, chronological 60/20/20 split, validation-quantile
  threshold, SHA-256 artifacts as canonical JSON, candidate/promote/rollback/disable, PSI drift that disables a
  model on severe shift, per-alert largest deviations.
- **Labelled scenario and evaluation:** seeded office scenario with six incidents and benign look-alikes;
  `netsentinel eval` writes incident recall, per-family precision, window AP for the forest vs the MAD
  baseline, timing, and SVG charts (`docs/eval/`).
- **Casework:** investigations with detections, notes and status; evidence graph per detection; versioned reviews
  with new dispositions; export jobs.
- **Accounts:** users with viewer/operator/admin roles, scrypt passwords, session cookie plus CSRF header,
  login throttling, per-user session revocation, audit log API.
- **Operations:** online backup with checksum manifest, verify, atomic restore, retention on the data clock,
  event quotas, numbered migrations, `/metrics` (Prometheus), `/healthz` and `/readyz`.
- **Web console:** nine views (overview, detections, investigations, traffic, assets, topology, models,
  sensors, admin) with sign-in, under a strict CSP.
- Dockerfile (non-root, read-only friendly), `docker-compose.yml` with an optional collector profile,
  `scripts/demo.sh`, Makefile targets, GitHub Actions CI (Python 3.11 to 3.13, demo, eval, Docker smoke test).
- Capability registry mapping plan capabilities C001 to C018 to modules and tests.
- Docs: architecture, detections, evaluation, operations, API, threat model; console screenshots.
- Tests: 47 to 244.

### Changed
- Review dispositions are now `confirmed_concern`, `benign`, `inconclusive` and `deferred`.
- `serve` refuses a non-loopback bind unless `--allow-remote` is given.
- Errors use one flat envelope (`code`, `message`, `request_id`, `retryable`), also for unknown routes.

### Fixed
- The collector no longer treats "not enrolled" as a network error and retries forever.
- An import with no supported files returns `400 no_supported_files` instead of an empty job.
- A password supplied through `NETSENTINEL_ADMIN_PASSWORD` is no longer printed or written to
  `credentials.json`.

## 0.1.0b1 (2026-12-17)

First beta of the NetSentinel plan: offline Zeek and Suricata import and sensor-API replay, canonical
event v1 with receipts and idempotency, coverage states, Community ID correlation, signature and baseline
detections, versioned reviews, redacted JSON and CSV export, a local web view, a golden fixture contract and a
seeded synthetic lab dataset.
