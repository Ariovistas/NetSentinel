# Architecture

NetSentinel is one Python process (FastAPI + SQLite) plus an optional file-tailing collector. Everything it
analyses arrives as Zeek JSON or Suricata EVE lines; it never opens a capture interface.

```mermaid
flowchart LR
  subgraph Sensor side
    Z[Zeek / Suricata<br/>already writing logs] --> C[collector<br/>tail + SQLite spool]
    F[log directory<br/>or uploaded files] --> I
  end
  C -- "ns.batch.v1<br/>idempotent batches" --> B[/POST /v1/sensor/batches/]
  I[/POST /v1/imports<br/>netsentinel import/] --> N
  B --> N[normalize<br/>canonical event v1]
  N --> L[(SQLite ledger<br/>events, receipts,<br/>coverage, audit)]
  L --> W[feature worker<br/>dirty minute windows]
  W --> R[rule + rarity<br/>detectors]
  W --> M[Isolation Forest<br/>active model]
  R --> D[detections<br/>evidence + coverage]
  M --> D
  D --> UI[web console<br/>+ JSON API]
  D --> X[investigations<br/>reviews, exports]
  L --> A[admin: backup,<br/>retention, metrics]
```

## Flow of one record

1. **Transport.** A batch carries `(sensor, epoch, batch_id)` and numbered records. The server stores a receipt
   with the batch digest; the same batch again returns the old receipt (`duplicate: true`), the same id with a
   different digest is a `409`. The collector seals batches before sending, so a retry after a timeout is
   recognised instead of being stored twice.
2. **Normalize.** `ingest.normalize` maps Zeek `conn`, `dns`, `ssl`, `capture_loss` and Suricata `flow`,
   `alert`, `dns`, `tls` to canonical event v1. Only allowlisted fields are kept, unknown fields are counted by
   name (`schema_diagnostics`), bad lines are rejected with a typed reason. Addresses are canonicalised and a
   Community ID v1 is computed for flows.
3. **Ledger.** Events, receipts, rejected-line counts and coverage samples land in one transaction. Each
   committed record marks its minute bucket dirty (`window_dirty.revision += 1`).
4. **Features.** `features.run_worker` recomputes dirty minutes into per-host vectors (feature version `fv1`).
   If more data arrives for a minute while it is being computed, that minute is left dirty for the next run
   (`stale_skips`), so a late record is never lost. A window is `final` once the data clock is two minutes past it.
5. **Detect.** Rules and rarity detectors read events and windows; the active Isolation Forest scores eligible
   windows (coverage `ok`, `final`), caching scores by input revision. Detections are grouped by a stable key,
   so re-running updates a detection in place and keeps its revision history.
6. **Casework.** Reviews are versioned (`expected_version`), investigations have their own version for status
   changes, exports pseudonymise addresses and withhold DNS/TLS names by default.

## Modules

| Module | Role | Plan capability |
|---|---|---|
| `store.py` | SQLite connection (WAL), numbered migrations, refuse newer schemas, `Tx` helper | C007, C018 |
| `workspace.py` | Workspaces, scopes, sensor registration and enrollment, capture policy, users, sessions, tokens | C001, C017 |
| `ingest.py`, `schema.py`, `communityid.py` | Batch contract, normalization, import planning, receipts, retention horizon | C002, C004, C005 |
| `collector.py` | Tails log files into a durable spool, seals batches, retries with jitter, dead-letters 4xx | C003, C004 |
| `analysis.py` | Minute buckets, coverage map, inventory, topology, snapshot version | C006, C008, C009, C010 |
| `features.py` | Dirty-window feature worker and the data clock | C011 |
| `detect.py`, `rarity.py` | Signature correlation, robust MAD baseline, beacon, DNS tunnel, NXDOMAIN, legacy TLS, upload | C012, C014 |
| `iforest.py`, `models.py` | Pure-Python Isolation Forest, chronological split, artifacts with SHA-256, promote/rollback, PSI drift | C013 |
| `scenarios.py`, `evaluation.py` | Seeded office scenario with labels, incident and window metrics, SVG charts | C014 |
| `casework.py` | Search with signed cursors, detection detail, reviews, investigations, evidence graph, exports | C015, C016 |
| `admin.py` | Backup with manifest, verify, restore, retention, status, Prometheus metrics | C017, C018 |
| `api.py` | HTTP API, auth dependencies, error envelope, security headers, static console | all |
| `cli.py` | `netsentinel` command: demo, serve, import, collect, eval, models, backup, retention | C018 |
| `static/` | Web console: plain ES module, no build step, strict CSP | C008-C010, C015, C016 |

## Storage

SQLite in WAL mode, one file per installation (`$NETSENTINEL_HOME/netsentinel.db`). Every table is keyed by
`workspace_id`, and every query filters on it; another workspace's item reads as `404`. Schema changes are
numbered migrations recorded in `schema_migrations`; opening a database from a newer release is refused rather
than guessed at. The plan's PostgreSQL target (row-level security, partitions) is not built; see the README.

## Concurrency

The API holds one connection guarded by a re-entrant lock. Imports run on a background thread with their own
connection and can be cancelled between files. The pipeline runs `inline` (tests), on a `thread` (server) or
`off`. The feature worker is safe to run repeatedly or concurrently: it compares revisions before it publishes.

## Why pure Python for the model

The Isolation Forest is about 150 lines with no NumPy or scikit-learn, so the artifact is plain JSON that can be
checksummed, diffed and loaded without pickle. It is range-aware (split ranges padded by a margin learned from
training), so values far outside anything seen in training isolate quickly instead of landing in a leaf.
