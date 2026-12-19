"""SQLite ledger with versioned migrations (plan C007 / C018).

SQLite stands in for the plan's PostgreSQL store on a single host. The transactional rules are the
plan's: one transaction per batch, a unique transport key per event, a per-batch receipt with a digest,
and no acknowledgment before commit. Schema changes are numbered migrations recorded in
``schema_migrations``; a database written by a newer release is refused instead of being guessed at.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

# Migration 1 is the 0.1 beta schema, kept byte-for-byte so beta databases upgrade in place.
BASE_DDL = """
CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  retain_names INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scopes (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  observation_domain TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('synthetic', 'offline_import', 'live')),
  owner_attestation TEXT NOT NULL,
  approved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sensors (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_seen TEXT
);
CREATE TABLE IF NOT EXISTS tokens (
  token_hash TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'sensor')),
  sensor_id TEXT,
  label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batches (
  sensor_id TEXT NOT NULL,
  epoch TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  digest TEXT NOT NULL,
  accepted_count INTEGER NOT NULL,
  duplicate_count INTEGER NOT NULL,
  rejected_count INTEGER NOT NULL,
  rejection_codes TEXT NOT NULL,
  import_id TEXT,
  received_at TEXT NOT NULL,
  PRIMARY KEY (sensor_id, epoch, batch_id)
);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  workspace_id TEXT NOT NULL,
  sensor_id TEXT NOT NULL,
  source_epoch TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  source_offset INTEGER NOT NULL,
  source_kind TEXT NOT NULL,
  record_type TEXT NOT NULL,
  source_schema TEXT NOT NULL,
  observed_us INTEGER NOT NULL,
  observed_at TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  duration_us INTEGER,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
  transport TEXT NOT NULL,
  app_proto TEXT,
  community_id TEXT,
  source_flow_id TEXT,
  quality_flags TEXT NOT NULL,
  details TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  UNIQUE (workspace_id, sensor_id, source_epoch, stream_id, source_offset)
);
CREATE INDEX IF NOT EXISTS ev_ws_time ON events(workspace_id, observed_us, event_id);
CREATE INDEX IF NOT EXISTS ev_ws_sensor_time ON events(workspace_id, sensor_id, observed_us);
CREATE INDEX IF NOT EXISTS ev_ws_src ON events(workspace_id, src_ip, observed_us);
CREATE INDEX IF NOT EXISTS ev_ws_dst ON events(workspace_id, dst_ip, observed_us);
CREATE INDEX IF NOT EXISTS ev_ws_cid ON events(workspace_id, community_id, observed_us);
CREATE TABLE IF NOT EXISTS schema_diagnostics (
  workspace_id TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  field_name TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, source_kind, field_name)
);
CREATE TABLE IF NOT EXISTS window_dirty (
  workspace_id TEXT NOT NULL,
  sensor_id TEXT NOT NULL,
  bucket_start_us INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, sensor_id, bucket_start_us)
);
CREATE TABLE IF NOT EXISTS import_jobs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  sensor_id TEXT NOT NULL,
  label TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  files TEXT NOT NULL,
  summary TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detections (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  group_key TEXT NOT NULL,
  kind TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip TEXT, dst_ip TEXT,
  first_us INTEGER NOT NULL,
  last_us INTEGER NOT NULL,
  facts TEXT NOT NULL,
  evidence_digest TEXT NOT NULL,
  revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  review_version INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (workspace_id, group_key)
);
CREATE INDEX IF NOT EXISTS det_ws_status ON detections(workspace_id, status, created_at);
CREATE TABLE IF NOT EXISTS detection_history (
  detection_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  evidence_digest TEXT NOT NULL,
  facts TEXT NOT NULL,
  recorded_at TEXT NOT NULL,
  PRIMARY KEY (detection_id, revision)
);
CREATE TABLE IF NOT EXISTS evidence_links (
  detection_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  role TEXT NOT NULL,
  method TEXT NOT NULL,
  confidence TEXT NOT NULL,
  PRIMARY KEY (detection_id, event_id, role)
);
CREATE TABLE IF NOT EXISTS review_history (
  detection_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  disposition TEXT NOT NULL,
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  reviewed_at TEXT NOT NULL,
  PRIMARY KEY (detection_id, version)
);
CREATE TABLE IF NOT EXISTS export_jobs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  manifest TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  at TEXT NOT NULL
);
"""

# Migration 2: the 1.0 tables (enrollment, sessions, feature windows, models, investigations).
V1_DDL = """
ALTER TABLE workspaces ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 7;
ALTER TABLE workspaces ADD COLUMN event_quota INTEGER NOT NULL DEFAULT 10000000;
ALTER TABLE workspaces ADD COLUMN clock TEXT NOT NULL DEFAULT 'data';
ALTER TABLE scopes ADD COLUMN allowed_interfaces TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scopes ADD COLUMN valid_until TEXT;
ALTER TABLE scopes ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sensors ADD COLUMN enrolled_at TEXT;
ALTER TABLE sensors ADD COLUMN config_fingerprint TEXT;
ALTER TABLE sensors ADD COLUMN heartbeat TEXT;
ALTER TABLE sensors ADD COLUMN heartbeat_at TEXT;
ALTER TABLE import_jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE import_jobs ADD COLUMN updated_at TEXT;
ALTER TABLE window_dirty ADD COLUMN processed_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE detections ADD COLUMN evidence_state TEXT NOT NULL DEFAULT 'available';
CREATE TABLE IF NOT EXISTS enrollment_codes (
  code_hash TEXT PRIMARY KEY,
  sensor_id TEXT NOT NULL REFERENCES sensors(id),
  expires_at TEXT NOT NULL,
  used_at TEXT
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  username TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  pw_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  csrf TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_failures (
  username TEXT NOT NULL,
  at_s REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS login_fail_user ON login_failures(username, at_s);
CREATE TABLE IF NOT EXISTS feature_windows (
  workspace_id TEXT NOT NULL,
  asset TEXT NOT NULL,
  bucket_start_us INTEGER NOT NULL,
  feature_version TEXT NOT NULL,
  input_revision INTEGER NOT NULL,
  coverage TEXT NOT NULL,
  final INTEGER NOT NULL,
  vector TEXT NOT NULL,
  computed_at TEXT NOT NULL,
  PRIMARY KEY (workspace_id, asset, bucket_start_us, feature_version)
);
CREATE INDEX IF NOT EXISTS fw_ws_bucket ON feature_windows(workspace_id, bucket_start_us);
CREATE TABLE IF NOT EXISTS worker_state (
  workspace_id TEXT PRIMARY KEY,
  last_run_at TEXT,
  runs INTEGER NOT NULL DEFAULT 0,
  windows_published INTEGER NOT NULL DEFAULT 0,
  stale_skips INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  detector_status TEXT
);
CREATE TABLE IF NOT EXISTS models (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  feature_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('candidate', 'active', 'retired', 'disabled')),
  params TEXT NOT NULL,
  artifact TEXT NOT NULL,
  artifact_sha256 TEXT NOT NULL,
  report TEXT NOT NULL,
  created_at TEXT NOT NULL,
  promoted_at TEXT,
  promoted_by TEXT,
  status_reason TEXT
);
CREATE TABLE IF NOT EXISTS model_scores (
  model_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  asset TEXT NOT NULL,
  bucket_start_us INTEGER NOT NULL,
  input_revision INTEGER NOT NULL,
  score REAL NOT NULL,
  PRIMARY KEY (model_id, asset, bucket_start_us)
);
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
  version INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigation_items (
  investigation_id TEXT NOT NULL REFERENCES investigations(id),
  detection_id TEXT NOT NULL,
  added_by TEXT NOT NULL,
  added_at TEXT NOT NULL,
  PRIMARY KEY (investigation_id, detection_id)
);
CREATE TABLE IF NOT EXISTS investigation_notes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id),
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  at TEXT NOT NULL
);
"""

MIGRATIONS: list[tuple[int, str, str]] = [
    (1, "beta-0.1 base schema", BASE_DDL),
    (2, "1.0 enrollment, sessions, features, models, investigations", V1_DDL),
]
SCHEMA_VERSION = MIGRATIONS[-1][0]


class SchemaTooNew(RuntimeError):
    """The database was written by a newer NetSentinel; refuse rather than guess."""


def applied_migrations(conn: sqlite3.Connection) -> list[int]:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL,"
        " applied_at TEXT NOT NULL)"
    )
    return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Apply pending migrations, each in its own transaction. Returns the versions applied now."""
    done = applied_migrations(conn)
    if done and max(done) > SCHEMA_VERSION:
        raise SchemaTooNew(f"database schema v{max(done)} is newer than this release (v{SCHEMA_VERSION})")
    applied = []
    for version, name, ddl in MIGRATIONS:
        if version in done:
            continue
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _statements(ddl):
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?,?,?)",
                (version, name, datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        applied.append(version)
    return applied


def _statements(ddl: str) -> list[str]:
    return [s.strip() for s in ddl.split(";") if s.strip()]


def connect(path: str | Path) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if str(path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = FULL")
    migrate(conn)
    return conn


class Tx:
    """BEGIN IMMEDIATE ... COMMIT, rolled back on any exception."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self):
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.conn.execute("COMMIT")
        else:
            self.conn.execute("ROLLBACK")
        return False
