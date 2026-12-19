"""Operations: backup / restore / verify, retention purge, status and Prometheus metrics (plan C017 / C018).

* Backups use SQLite's online backup API, so a running server keeps writing while it copies. Each backup
  gets a manifest (schema version, table row counts, SHA-256 of the file) and ``verify`` re-checks all of it
  plus ``PRAGMA integrity_check``.
* Restore never overwrites in place: it verifies the backup, then writes a new database file next to the
  target and swaps it in with an atomic rename, keeping the previous file as ``.pre-restore``.
* Retention deletes events older than the workspace horizon (data clock or wall clock), marks detections
  whose evidence was purged as ``evidence_state = 'partially_purged'`` / ``'purged'`` and records it in the
  audit log. ``dry_run`` reports the same numbers without deleting anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, analysis, ingest, store
from .store import Tx
from .workspace import audit, now_iso

COUNTED_TABLES = ["workspaces", "sensors", "batches", "events", "detections", "evidence_links", "review_history",
                  "feature_windows", "models", "investigations", "audit_events"]
STARTED = time.time()


class BackupError(Exception):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return "sha256:" + h.hexdigest()


def _counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in COUNTED_TABLES}  # noqa: S608


def backup(conn: sqlite3.Connection, dest_dir: str | Path) -> dict:
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    target = dest_dir / f"netsentinel-{stamp}.db"
    out = sqlite3.connect(str(target))
    try:
        conn.backup(out)
    finally:
        out.close()
    check = sqlite3.connect(str(target))
    try:
        counts = _counts(check)
        version = max(r[0] for r in check.execute("SELECT version FROM schema_migrations"))
    finally:
        check.close()
    manifest = {"schema": "ns.backup.v1", "file": target.name, "sha256": _sha256(target),
                "bytes": target.stat().st_size, "schema_version": version, "row_counts": counts,
                "created_at": now_iso(), "netsentinel": __version__}
    (dest_dir / (target.name + ".manifest.json")).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify(backup_file: str | Path) -> dict:
    path = Path(backup_file)
    manifest_path = path.with_name(path.name + ".manifest.json")
    problems = []
    if not path.is_file():
        raise BackupError(f"backup file not found: {path.name}")
    if not manifest_path.is_file():
        raise BackupError("manifest missing next to the backup file")
    manifest = json.loads(manifest_path.read_text())
    if _sha256(path) != manifest["sha256"]:
        problems.append("checksum_mismatch")
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                problems.append("integrity_check_failed")
            counts = _counts(conn)
            if counts != manifest["row_counts"]:
                problems.append("row_counts_differ")
            version = max(r[0] for r in conn.execute("SELECT version FROM schema_migrations"))
            if version > store.SCHEMA_VERSION:
                problems.append("schema_newer_than_this_release")
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        problems.append("not_a_database")
    return {"file": path.name, "ok": not problems, "problems": problems, "manifest": manifest}


def restore(backup_file: str | Path, target_db: str | Path) -> dict:
    result = verify(backup_file)
    if not result["ok"]:
        raise BackupError("backup failed verification: " + ", ".join(result["problems"]))
    target = Path(target_db)
    staging = target.with_name(target.name + ".restoring")
    src = sqlite3.connect(f"file:{Path(backup_file)}?mode=ro", uri=True)
    dst = sqlite3.connect(str(staging))
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()
    if target.exists():
        os.replace(target, target.with_name(target.name + ".pre-restore"))
        for suffix in ("-wal", "-shm"):
            side = target.with_name(target.name + suffix)
            if side.exists():
                side.unlink()
    os.replace(staging, target)
    conn = store.connect(target)
    try:
        counts = _counts(conn)
    finally:
        conn.close()
    return {"restored": target.name, "from": Path(backup_file).name, "row_counts": counts}


def retention(conn: sqlite3.Connection, ws: str, *, dry_run: bool = True, actor: str = "cli") -> dict:
    row = conn.execute("SELECT retention_days, clock FROM workspaces WHERE id = ?", (ws,)).fetchone()
    horizon = ingest.retention_horizon_us(conn, ws, row["retention_days"], row["clock"])
    if horizon is None:
        return {"dry_run": dry_run, "events": 0, "detections_affected": 0, "horizon": None}
    old = conn.execute("SELECT COUNT(*) FROM events WHERE workspace_id = ? AND observed_us < ?",
                       (ws, horizon)).fetchone()[0]
    affected = conn.execute(
        """SELECT l.detection_id, COUNT(*) total,
             SUM(CASE WHEN e.observed_us < ? THEN 1 ELSE 0 END) old
           FROM evidence_links l JOIN events e ON e.event_id = l.event_id
           WHERE e.workspace_id = ? GROUP BY l.detection_id HAVING old > 0""", (horizon, ws)).fetchall()
    result = {"dry_run": dry_run, "retention_days": row["retention_days"], "clock": row["clock"],
              "horizon": analysis._iso_sec(horizon), "events": old, "detections_affected": len(affected)}
    if dry_run or not old:
        return result
    with Tx(conn):
        for a in affected:
            state = "purged" if a["old"] == a["total"] else "partially_purged"
            conn.execute("UPDATE detections SET evidence_state = ? WHERE id = ?", (state, a["detection_id"]))
        conn.execute("""DELETE FROM evidence_links WHERE event_id IN
                        (SELECT event_id FROM events WHERE workspace_id = ? AND observed_us < ?)""", (ws, horizon))
        conn.execute("DELETE FROM feature_windows WHERE workspace_id = ? AND bucket_start_us < ?", (ws, horizon))
        conn.execute("DELETE FROM events WHERE workspace_id = ? AND observed_us < ?", (ws, horizon))
        audit(conn, ws, actor, "retention.purge", f"{old} events before {result['horizon']}")
    return result


def status(conn: sqlite3.Connection, ws: str) -> dict:
    counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t} WHERE workspace_id = ?", (ws,)).fetchone()[0]  # noqa: S608
              for t in ("events", "detections", "feature_windows", "models", "investigations")}
    counts["batches"] = conn.execute("SELECT COUNT(*) FROM batches b JOIN sensors s ON s.id = b.sensor_id"
                                     " WHERE s.workspace_id = ?", (ws,)).fetchone()[0]
    worker = conn.execute("SELECT * FROM worker_state WHERE workspace_id = ?", (ws,)).fetchone()
    dirty = conn.execute("SELECT COUNT(*) FROM window_dirty WHERE workspace_id = ? AND revision > processed_revision",
                         (ws,)).fetchone()[0]
    ws_row = conn.execute("SELECT * FROM workspaces WHERE id = ?", (ws,)).fetchone()
    page = conn.execute("PRAGMA page_count").fetchone()[0] * conn.execute("PRAGMA page_size").fetchone()[0]
    return {
        "version": __version__, "schema_version": max(store.applied_migrations(conn)), "counts": counts,
        "event_quota": ws_row["event_quota"], "quota_used": round(counts["events"] / ws_row["event_quota"], 4),
        "retention_days": ws_row["retention_days"], "clock": ws_row["clock"], "database_bytes": page,
        "worker": {"last_run_at": worker["last_run_at"] if worker else None,
                   "runs": worker["runs"] if worker else 0,
                   "windows_published": worker["windows_published"] if worker else 0,
                   "stale_skips": worker["stale_skips"] if worker else 0,
                   "last_error": worker["last_error"] if worker else None, "dirty_buckets": dirty},
        "uptime_seconds": int(time.time() - STARTED),
    }


def metrics(conn: sqlite3.Connection) -> str:
    """Prometheus text exposition. Labels carry workspace ids and fixed codes only, never addresses."""
    lines = []

    def metric(name: str, kind: str, helptext: str, samples: list[tuple[dict, float]]) -> None:
        lines.append(f"# HELP {name} {helptext}")
        lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            lab = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
            lines.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

    metric("netsentinel_build_info", "gauge", "Build information.", [({"version": __version__}, 1)])
    metric("netsentinel_uptime_seconds", "gauge", "Seconds since the process started.",
           [({}, int(time.time() - STARTED))])
    metric("netsentinel_events_stored", "gauge", "Canonical events stored.",
           [({"workspace": r[0], "source": r[1]}, r[2]) for r in conn.execute(
               "SELECT workspace_id, source_kind, COUNT(*) FROM events GROUP BY 1, 2")])
    metric("netsentinel_batches_total", "counter", "Batches committed, by sensor.",
           [({"workspace": r[0], "sensor": r[1]}, r[2]) for r in conn.execute(
               "SELECT s.workspace_id, b.sensor_id, COUNT(*) FROM batches b JOIN sensors s ON s.id = b.sensor_id"
               " GROUP BY 1, 2")])
    metric("netsentinel_records_rejected_total", "counter", "Records rejected at normalization.",
           [({"workspace": r[0]}, r[1]) for r in conn.execute(
               "SELECT s.workspace_id, COALESCE(SUM(b.rejected_count), 0) FROM batches b"
               " JOIN sensors s ON s.id = b.sensor_id GROUP BY 1")])
    metric("netsentinel_detections", "gauge", "Detections by kind and status.",
           [({"workspace": r[0], "kind": r[1], "status": r[2]}, r[3]) for r in conn.execute(
               "SELECT workspace_id, kind, status, COUNT(*) FROM detections GROUP BY 1, 2, 3")])
    metric("netsentinel_dirty_windows", "gauge", "Minute buckets waiting for the feature worker.",
           [({"workspace": r[0]}, r[1]) for r in conn.execute(
               "SELECT workspace_id, COUNT(*) FROM window_dirty WHERE revision > processed_revision GROUP BY 1")])
    metric("netsentinel_worker_runs_total", "counter", "Feature worker runs.",
           [({"workspace": r[0]}, r[1]) for r in conn.execute("SELECT workspace_id, runs FROM worker_state")])
    metric("netsentinel_worker_stale_skips_total", "counter", "Windows skipped because late data arrived mid-run.",
           [({"workspace": r[0]}, r[1]) for r in conn.execute("SELECT workspace_id, stale_skips FROM worker_state")])
    metric("netsentinel_active_models", "gauge", "Promoted (active) models.",
           [({"workspace": r[0]}, r[1]) for r in conn.execute(
               "SELECT workspace_id, COUNT(*) FROM models WHERE status = 'active' GROUP BY 1")])
    metric("netsentinel_sensor_last_seen_timestamp_seconds", "gauge", "Last batch or heartbeat from a sensor.",
           [({"workspace": r[0], "sensor": r[1]}, _epoch(r[2])) for r in conn.execute(
               "SELECT workspace_id, id, COALESCE(heartbeat_at, last_seen) FROM sensors") if r[2]])
    return "\n".join(lines) + "\n"


def _epoch(text: str) -> int:
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0
