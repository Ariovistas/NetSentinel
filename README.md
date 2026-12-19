# NetSentinel

[![CI](https://github.com/Ariovistas/NetSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Ariovistas/NetSentinel/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/store-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)
![Tests: 244](https://img.shields.io/badge/tests-244%20passing-2e7d6b)
![Passive only](https://img.shields.io/badge/capture-passive%20only-6b5b95)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

**See what happened on a network, which detections deserve a look, and how sure you can be about the data behind them.**

NetSentinel is a passive, local-first network observability and detection workbench. It reads Zeek and Suricata
logs (uploaded, replayed, or tailed by a small collector), normalizes them into one evidence model, keeps track of
which minutes the sensor actually saw, and raises explainable detections from seven rule families and an Isolation
Forest. Analysts review them, group them into investigations and export redacted evidence bundles.

It never opens a capture interface, scans or probes anything. The bundled data is synthetic and uses only the
documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).

![NetSentinel overview](docs/screenshots/overview.png)

---

## Try it in one command

```bash
git clone https://github.com/Ariovistas/NetSentinel.git && cd NetSentinel
pip install -e .           # Python 3.11+, no other services
./scripts/demo.sh          # or: make demo   or, without Python: docker compose up --build
```

`demo.sh` creates a throwaway workspace in `.netsentinel-demo`, generates a four-hour office
scenario with six planted incidents and three benign look-alikes, and runs the whole pipeline in about seven seconds:

```text
NetSentinel 1.0.0 demo - synthetic data only, no packet capture


[1] Scope policy and sensor enrollment
  replay sensor asks to capture on eth0 -> allowed=False (scope_mode_synthetic_never_allows_capture)
  registered collector-71ec in an offline_import scope; one-use code exchanged for its own token
  reusing the same enrollment code -> refused (enrollment_refused)
  collector asks to capture on eth0 -> allowed=False (scope_mode_offline_import_never_allows_capture)

[2] Generate a seeded office scenario (labels kept aside for scoring)
  34800 log lines, 19 hosts, 240 minutes -> .netsentinel-demo/data/office

[3] Import, then replay the same files
  IMPORT office: 34800 lines -> accepted 34800, rejected 0, duplicate records 0 [complete]
  REPLAY office: same files again -> 70 of 70 batch(es) matched an earlier receipt, 0 new events
  logical event count before/after replay: 34800 / 34800 (unchanged)

[4] Coverage: minutes we can vouch for, not just minutes with traffic
  08:00 [############################################################]
  09:00 [########################################~~~~################]
  10:00 [########################...#################################]
  11:00 [############################################################]
  # ok   ~ degraded (capture loss)   ? unknown   . no data (not zero!)
  minutes: ok 233, degraded 4, unknown 0, no data 3
  feature buckets published: 239 (feature version fv1)
  rule detections: 11

[5] Train an Isolation Forest on the oldest 60% of clean minutes, then promote it
  model a5553b03 (candidate): 2602 train / 865 validation / 869 held-out windows
  threshold 0.691 (validation score quantile 0.99); held-out alert rate 0.0081; artifact sha256 sha256:74a2166f80a4...
  promoted; rescoring added 18 ML detection(s)

[6] Detections
  ml_anomaly            18   e.g. [unrated] Isolation Forest: unusual minute for 192.0.2.33
  beacon_periodicity     3   e.g. [unrated] Regular check-ins from 192.0.2.38 to 203.0.113.90:443 every ~900 s
  signature              3   e.g. [medium] NS-TEST synthetic internal port sweep
  tls_legacy             1   e.g. [low] Legacy TLSv10 sessions from 192.0.2.38 to 203.0.113.90
  baseline_anomaly       1   e.g. [unrated] Unusual connection count from 192.0.2.23 for one minute
  dns_tunnel             1   e.g. [unrated] Long random DNS names from 192.0.2.27 under one parent domain
  nxdomain_burst         1   e.g. [unrated] Burst of failed DNS lookups (NXDOMAIN) from 192.0.2.35
  upload_volume          1   e.g. [unrated] Large upload from 192.0.2.29 to 198.51.100.200 (152 MiB out)

[7] Score against the scenario's labels
  beacon         192.0.2.41     caught  by beacon_periodicity, signature
  port_scan      192.0.2.23     caught  by baseline_anomaly, ml_anomaly, signature
  dns_tunnel     192.0.2.27     caught  by dns_tunnel, ml_anomaly
  dga_nxdomain   192.0.2.35     caught  by ml_anomaly, nxdomain_burst
  exfil_upload   192.0.2.29     caught  by beacon_periodicity, ml_anomaly, upload_volume
  legacy_tls     192.0.2.38     caught  by beacon_periodicity, tls_legacy
  incident recall 1.0; precision by family: signature 1.0, baseline_anomaly 1.0, beacon_periodicity 1.0, dns_tunnel 1.0, nxdomain_burst 1.0, tls_legacy 1.0, upload_volume 1.0, ml_anomaly 0.222

[8] Casework: review, investigation, redacted export
  reviewed "Regular check-ins from 192.0.2.41 to 203.0.113.77:443 every ~60 s" as confirmed_concern
  investigation 'Possible staged exfiltration (demo)' with 4 detection(s) and a note
  redacted export: 4 detections, 106 evidence links, digest sha256:099c21bac16e... -> .netsentinel-demo/exports/export-05ef3b3a.json

[9] Backup and verify
  netsentinel-20261218T031448180721Z.db: 46829568 bytes, verify ok=True

Done in 7.4 s. Next: `netsentinel serve` and sign in as admin / (the password you set in NETSENTINEL_ADMIN_PASSWORD)
```

Then run `netsentinel --home .netsentinel-demo serve` and open <http://127.0.0.1:8027>. Without
`NETSENTINEL_ADMIN_PASSWORD` the demo prints a generated password once and keeps it in `credentials.json`.

## What it does

**Getting data in, exactly once**
- **Three ways in:** upload or import a directory of logs, replay a directory through the sensor API, or run
  `netsentinel collect` next to Zeek/Suricata to tail files into a durable spool and ship sealed batches.
- **Idempotent transport:** every batch has a `(sensor, epoch, batch_id)` key and a digest. Re-sending returns the
  original receipt, a changed batch under the same id is a `409`, and replaying a whole dataset adds zero events.
- **Canonical event v1:** Zeek `conn`, `dns`, `ssl`, `capture_loss` and Suricata `flow`, `alert`, `dns`, `tls`
  become one schema. Only allowlisted fields are kept; bad lines are rejected with a typed reason and never stop
  the rest of the file. Community ID v1 is computed for every flow and checked against the reference vectors.

**Coverage you can trust**
- Every minute is `ok`, `degraded` (capture loss), `unknown` or `no_data`. A quiet minute with good coverage is a
  measured zero; a minute with no sensor data is never drawn as zero, and the baseline and the model never learn
  from it.
- Retention and "late" are measured on the data clock (the newest event), so importing last month's capture is
  not deleted on arrival.

**Explainable detections**

| Family | Looks for |
|---|---|
| `signature` | Suricata alerts grouped by signature, source and 5 minutes, joined to Zeek by Community ID |
| `baseline_anomaly` | A host far above its own median (robust median/MAD), on ok minutes only |
| `beacon_periodicity` | Regular check-ins to a destination few lab hosts use |
| `dns_tunnel` | Many long, high-entropy labels under one parent domain |
| `nxdomain_burst` | Bursts of distinct failed lookups from one host |
| `tls_legacy` | SSLv3 / TLS 1.0 / 1.1 to a rarely used server |
| `upload_volume` | Large, one-sided uploads to one external address |
| `ml_anomaly` | Minutes an Isolation Forest scores above its validation threshold, with the inputs that deviate most |

Each detection keeps its policy string, evidence links with a method and confidence, the coverage of the minutes
it spans and its revision history. See [docs/DETECTIONS.md](docs/DETECTIONS.md) for thresholds and known look-alikes.

**A model lifecycle you can audit**
- Pure-Python Isolation Forest (no pickle, no NumPy) trained on clean, `ok` windows with a chronological
  60/20/20 split; threshold from the validation score quantile; artifact stored as canonical JSON with SHA-256.
- Candidate, promote, rollback and disable, each audited. PSI drift is checked on every scoring run and a severe
  shift on three or more inputs disables the model with the reason shown.

**Casework**
- Versioned reviews (`confirmed_concern`, `benign`, `inconclusive`, `deferred`) with optimistic locking.
- Investigations that collect detections and notes, an evidence graph per detection, and exports that are
  redacted by default (pseudonymised addresses, no DNS/TLS names). Unredacted exports are admin-only.

**Operations**
- Users with `viewer` / `operator` / `admin` roles, scrypt passwords, `HttpOnly` session cookie plus CSRF header,
  login throttling, sensor enrollment by one-use code, token revocation, audit log.
- Online backup with a checksum manifest, verify and atomic restore; numbered migrations that refuse a newer
  schema; Prometheus metrics; health and readiness probes.

## Screenshots

| | |
|---|---|
| ![Detections](docs/screenshots/detections.png) | ![Investigation](docs/screenshots/investigation.png) |
| **Detections:** family, severity, review state and coverage at a glance | **Investigation:** grouped detections, notes, evidence graph |
| ![Traffic and coverage](docs/screenshots/traffic.png) | ![Models](docs/screenshots/models.png) |
| **Traffic:** per-minute volume with coverage bands | **Models:** candidate vs active, threshold, drift, rollback |
| ![Topology](docs/screenshots/topology.png) | ![Sensors](docs/screenshots/sensors.png) |
| **Topology:** observed conversations between assets | **Sensors and scopes:** health, capture policy, register and revoke |

More: [assets](docs/screenshots/assets.png), [admin](docs/screenshots/admin.png).

## Architecture

```mermaid
flowchart LR
  Z[Zeek / Suricata logs] --> C[collector<br/>tail + spool]
  F[uploaded files] --> I[imports]
  C -- "ns.batch.v1" --> B[sensor API]
  B --> N[normalize<br/>canonical event v1]
  I --> N
  N --> L[(SQLite ledger<br/>events, receipts,<br/>coverage, audit)]
  L --> W[feature worker<br/>dirty minute windows]
  W --> R[rule + rarity detectors]
  W --> M[Isolation Forest]
  R --> D[detections]
  M --> D
  D --> UI[web console + JSON API]
  D --> X[reviews, investigations,<br/>redacted exports]
```

One Python process (FastAPI, SQLite in WAL mode) serves the API and a no-build web console under a strict
Content Security Policy. A feature worker recomputes only the minutes that changed and leaves a minute dirty if
late data arrives mid-run. Details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Evaluation

`netsentinel eval` scores every detector against the scenario's labels and writes a report and two charts
([docs/eval](docs/eval/eval-report.md)).

| | |
|---|---|
| ![Detections by family](docs/eval/detections-by-family.svg) | ![Precision-recall](docs/eval/pr-curve.svg) |

- Incident recall **1.0**: all six planted incidents caught, each by the family meant to catch it.
- Every rule family has precision **1.0** and none fired on a benign look-alike (update wave, NAS backup, video call).
- The Isolation Forest's precision is about **0.22**: most of what it flags is rare but harmless. It is shown as
  unrated and says so. On held-out windows the simple MAD baseline actually ranks attacks better (AP 1.0 vs 0.82);
  [docs/EVALUATION.md](docs/EVALUATION.md) keeps both numbers and the caveats.

## Setup

Requires Python 3.11 or newer. No other services.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
netsentinel demo                     # or: netsentinel init, then import your own logs
netsentinel serve                    # http://127.0.0.1:8027
```

### Docker

```bash
docker compose up --build                       # console on http://127.0.0.1:8027, demo data on first start
NETSENTINEL_ADMIN_PASSWORD=pick-one docker compose up --build
docker compose --profile collector up           # also tail ./sensor-logs (set NETSENTINEL_ENROLL_CODE)
```

The container runs as a non-root user with a read-only root filesystem and no Linux capabilities; data lives in
the `netsentinel-data` volume.

### Your own logs

```bash
netsentinel init --name "Home lab"                 # scope + admin user; add --withhold-names to drop DNS/TLS names
netsentinel import /path/to/zeek-or-eve-logs       # conn/dns/ssl/capture_loss JSON logs and eve.json
netsentinel serve
```

Zeek must write JSON (`LogAscii::use_json=T`); TSV logs are rejected with `zeek_tsv_not_supported`.

## CLI

| Command | What it does |
|---|---|
| `demo [--lab] [--if-empty]` | End-to-end demo: scope, scenario, import, replay, models, evaluation, casework, backup |
| `init`, `create-user` | Create a workspace and admin, add users with a role |
| `import DIR`, `replay DIR` | Import logs directly, or send them through the sensor API |
| `collect --dir DIR --enroll CODE --loop` | Tail logs and ship batches through a durable spool |
| `serve [--host --port --allow-remote]` | API and web console (loopback unless `--allow-remote`) |
| `generate`, `eval [--strict]` | Write the labelled scenario; score detectors and write the report |
| `train`, `models`, `promote ID`, `rollback` | Model lifecycle |
| `status`, `migrate`, `backup`, `verify-backup`, `restore`, `retention [--apply]` | Operations |
| `check-fixture` | Run the 17-check golden fixture contract |

Every command takes `--home DIR` (or `NETSENTINEL_HOME`).

## API

About 50 routes under `/v1`, documented in [docs/API.md](docs/API.md) and served as OpenAPI at `/docs` while
running. A quick look:

```bash
TOKEN=$(python -c "import json;print(json.load(open('.netsentinel-demo/credentials.json'))['admin_token'])")
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8027/v1/overview | python -m json.tool | head
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8027/v1/detections?kind=dns_tunnel"
```

## Tests and quality

```bash
make lint          # ruff
make test          # 244 tests
make fixture-replay  # golden fixture contract, 17 checks
make eval          # fails unless every labelled incident is caught
```

The suite covers ingest edge cases, idempotency and conflicts, coverage, every detector with positive and
look-alike cases, the Isolation Forest, model lifecycle and drift, casework, the collector's spool and retries
(with a fake flaky server), the API's auth, CSRF, roles and errors, backups and the CLI. Each of the plan's 18
capabilities is mapped to its tests in [registry/capabilities.yaml](registry/capabilities.yaml), and a test checks
that every test it names exists. CI runs lint, tests, the fixture, the demo and the evaluation on Python 3.11 to
3.13, checks the console's JavaScript, and builds and smoke-tests the Docker image.

## Project layout

```text
src/netsentinel/     api, cli, ingest, schema, collector, analysis, features, detect, rarity,
                     iforest, models, casework, admin, workspace, store, scenarios, evaluation
src/netsentinel/static/   web console (plain ES module, no build step)
fixtures/            golden lab fixture and expected results
registry/            capability registry (plan C001-C018 -> modules -> tests)
docs/                architecture, detections, evaluation, operations, API, threat model, screenshots
scripts/             demo.sh, make_lab_fixture.py
```

## Scope and what is not built

This implements the NetSentinel design plan as a single-node workbench. Deliberately not built:

- **Packet capture.** The plan's Rust capture reader is not here; the collector tails logs that an existing
  Zeek or Suricata sensor writes. Scopes and the capture-check API are in place and fail closed.
- **PostgreSQL / multi-node.** One SQLite file per installation; workspaces are isolated by query, not by
  row-level security.
- **SSO, MFA and TLS.** Local users only; put a reverse proxy with TLS in front for anything beyond loopback.
- **Real-world accuracy claims.** The evaluation uses a synthetic scenario built by this project.

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Detections](docs/DETECTIONS.md) · [Evaluation](docs/EVALUATION.md) ·
[Operations](docs/OPERATIONS.md) · [API](docs/API.md) · [Threat model](docs/THREAT_MODEL.md) ·
[Lab fixture](docs/lab-fixture.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).

---

Part of [my software portfolio](https://ariovistas.github.io): projects across AI, security, cloud, DevOps, backend and web.
