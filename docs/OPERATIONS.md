# Operations

Everything lives in one directory: `$NETSENTINEL_HOME` (or `--home`, default `./.netsentinel`). It holds
`netsentinel.db` (SQLite, WAL; model artifacts are stored in it as canonical JSON), `credentials.json` (mode 0600,
created by `init`/`demo`), `backups/`, `exports/` and, after `demo`, the generated scenario under `data/`.

## Running

| Way | Command | Notes |
|---|---|---|
| Local | `netsentinel demo && netsentinel serve` | Binds `127.0.0.1:8027`. A non-loopback bind needs `--allow-remote` and should sit behind TLS |
| Docker | `docker compose up --build` | Seeds the demo on first start (`demo --if-empty`), publishes on `127.0.0.1:8027`, read-only root filesystem, all capabilities dropped, non-root user `10001` |
| Collector | `docker compose --profile collector up` | Tails `./sensor-logs`, needs `NETSENTINEL_ENROLL_CODE` from the console's Sensors page |

Set `NETSENTINEL_ADMIN_PASSWORD` before the first start to choose the console password; otherwise one is
generated and printed once (and kept in `credentials.json`). Health: `GET /healthz` (process up),
`GET /readyz` (database open and migrated).

## Sensors

```bash
# On the server, as an admin: create a sensor and a one-use enrollment code (also on the Sensors page)
# On the sensor host, next to Zeek/Suricata output:
netsentinel collect --dir /opt/zeek/logs/current --server https://netsentinel.lab:8027 --enroll <CODE> --loop
```

The collector keeps byte offsets and unsent batches in a SQLite spool, so a restart or a server outage loses
nothing. Batches are sealed before sending: a retry sends the identical batch and the server answers with the
original receipt. Rejections (`4xx` other than `408`/`429`) go to a dead-letter table instead of being retried forever; network errors
and `5xx` back off with jitter. Revoking a sensor stops its token at once.

## Backup and restore

```bash
netsentinel backup                    # online SQLite backup + manifest (sha256, row counts, schema version)
netsentinel verify-backup backups/netsentinel-<stamp>.db
netsentinel restore backups/netsentinel-<stamp>.db   # verifies first, then swaps the file atomically
```

A restore refuses a backup whose checksum, `PRAGMA integrity_check` or row counts do not match its manifest, or
whose schema is newer than this release. Stop the server before restoring.

## Retention and quotas

Retention runs on the **data clock** (the newest event time), not the wall clock, so importing old captures never
deletes them on arrival. `netsentinel retention` is a dry run that prints what would go; add `--apply` to purge.
Records older than the horizon are refused at import with reason `older_than_retention`. Each workspace has an
event quota; a batch that would pass it is refused with a capacity error (`507`) and nothing is stored.

## Upgrades

`netsentinel migrate` applies numbered schema migrations and prints the version. The server applies them on
start too. A database written by a newer release is refused rather than opened.

## Metrics

`GET /metrics` (admin token) serves Prometheus text: build info, uptime, events stored, batches by sensor,
rejected records by reason, detections by kind and status, dirty windows, worker runs and stale skips, active
models and each sensor's last-seen time.

## Models

```bash
netsentinel train              # candidate Isolation Forest on clean, ok-coverage windows (60/20/20 by time)
netsentinel models             # list; * marks the active model
netsentinel promote <model_id> # activate and rescore
netsentinel rollback           # reactivate the previous model
```

Training refuses fewer than 200 eligible windows. Each artifact records its feature version, split, threshold
rule, training data hash and SHA-256; a model whose artifact checksum no longer matches is not loaded. Drift
(PSI per feature) is checked on each scoring run; a severe shift on three or more inputs disables the model and
says why on the Models page.
