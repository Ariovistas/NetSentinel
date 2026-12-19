"""Transactional batch intake and offline log import (plan C002 / C004 / C007, beta).

Rules kept from the plan:
* transport event key = (workspace, sensor, epoch, stream, source offset); never a timestamp or
  Community ID;
* a batch is identified by (sensor, epoch, batch_id) and its digest. The same digest returns the
  prior outcome; a changed digest under the same ID is a conflict;
* valid records, rejection counters, the receipt and dirty-window markers commit in one transaction,
  and the receipt says ``durable: true`` only after that commit.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from collections import Counter
from pathlib import Path

from . import schema
from .store import Tx
from .workspace import NAMESPACE, audit, now_iso, sensor_row

BATCH_SCHEMA = "ns.batch.v1"
MAX_RECORDS = 500
MAX_LINE = 64 * 1024
MAX_FILE = 50 * 1024 * 1024
BUCKET_US = 60_000_000
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

FILE_STREAMS = [
    (re.compile(r"^conn.*\.(log|json|jsonl)$"), "zeek.conn"),
    (re.compile(r"^dns.*\.(log|json|jsonl)$"), "zeek.dns"),
    (re.compile(r"^ssl.*\.(log|json|jsonl)$"), "zeek.ssl"),
    (re.compile(r"^capture_loss.*\.(log|json|jsonl)$"), "zeek.capture_loss"),
    (re.compile(r"^eve.*\.(json|jsonl)$"), "suricata.eve"),
]


class EnvelopeError(Exception):
    """The whole batch is structurally invalid; nothing was committed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class BatchConflict(Exception):
    """Same (sensor, epoch, batch_id) was already committed with a different digest."""


class CapacityError(Exception):
    """Accepting the batch would exceed the workspace event quota. Nothing was committed (HTTP 429)."""


class ImportCancelled(Exception):
    """An import job was cancelled between batches."""


def batch_digest(envelope: dict) -> str:
    return "sha256:" + hashlib.sha256(schema.canonical_json(envelope).encode()).hexdigest()


def _check_envelope(envelope) -> None:
    if not isinstance(envelope, dict):
        raise EnvelopeError("invalid_envelope", "batch must be a JSON object")
    if envelope.get("schema_version") != BATCH_SCHEMA:
        raise EnvelopeError("unsupported_schema", f"schema_version must be {BATCH_SCHEMA}")
    try:
        uuid.UUID(str(envelope.get("epoch")))
    except ValueError:
        raise EnvelopeError("invalid_envelope", "epoch must be a UUID") from None
    if not isinstance(envelope.get("batch_id"), str) or not _ID_RE.match(envelope["batch_id"]):
        raise EnvelopeError("invalid_envelope", "batch_id must be 1-64 chars of [A-Za-z0-9._-]")
    records = envelope.get("records")
    if not isinstance(records, list) or not records:
        raise EnvelopeError("invalid_envelope", "records must be a non-empty list")
    if len(records) > MAX_RECORDS:
        raise EnvelopeError("batch_too_large", f"at most {MAX_RECORDS} records per batch")
    for item in records:
        if not isinstance(item, dict) or set(item) - {"stream", "source", "offset", "data"}:
            raise EnvelopeError("invalid_envelope", "record items take stream, source, offset, data")
        if item.get("stream") not in schema.STREAMS:
            raise EnvelopeError("invalid_envelope", "unsupported stream")
        if "source" in item and (not isinstance(item["source"], str) or not _ID_RE.match(item["source"])):
            raise EnvelopeError("invalid_envelope", "source must be 1-64 chars of [A-Za-z0-9._-]")
        off = item.get("offset")
        if isinstance(off, bool) or not isinstance(off, int) or not 0 <= off < 2**62:
            raise EnvelopeError("invalid_envelope", "offset must be a non-negative integer")


def _decode(data):
    """Records may arrive pre-parsed or as raw JSON lines from a log file."""
    if isinstance(data, str):
        if len(data) > MAX_LINE:
            raise schema.Reject("line_too_long")
        if data.lstrip().startswith("#"):
            raise schema.Reject("zeek_tsv_not_supported")
        try:
            return json.loads(data)
        except (json.JSONDecodeError, RecursionError):
            raise schema.Reject("malformed_json") from None
    return data


def ingest_batch(conn: sqlite3.Connection, workspace_id: str, sensor_id: str, envelope: dict,
                 *, import_id: str | None = None) -> dict:
    _check_envelope(envelope)
    digest = batch_digest(envelope)
    epoch, batch_id = str(envelope["epoch"]), envelope["batch_id"]
    ws = conn.execute("SELECT retain_names, retention_days, event_quota, clock FROM workspaces WHERE id = ?",
                      (workspace_id,)).fetchone()
    retain_names = bool(ws["retain_names"])

    with Tx(conn):
        prior = conn.execute(
            "SELECT * FROM batches WHERE sensor_id = ? AND epoch = ? AND batch_id = ?",
            (sensor_id, epoch, batch_id),
        ).fetchone()
        if prior is not None:
            if prior["digest"] != digest:
                raise BatchConflict(batch_id)
            return {
                "batch_id": batch_id, "digest": digest, "accepted": prior["accepted_count"],
                "duplicate": True, "duplicate_records": prior["duplicate_count"],
                "rejected": prior["rejected_count"],
                "rejection_codes": json.loads(prior["rejection_codes"]), "durable": True,
            }

        count = conn.execute("SELECT COUNT(*) FROM events WHERE workspace_id = ?", (workspace_id,)).fetchone()[0]
        if count + len(envelope["records"]) > ws["event_quota"]:
            raise CapacityError(f"workspace event quota of {ws['event_quota']} would be exceeded")
        horizon = retention_horizon_us(conn, workspace_id, ws["retention_days"], ws["clock"])

        accepted = duplicates = 0
        rejections: Counter[str] = Counter()
        diagnostics: Counter[tuple[str, str]] = Counter()
        dirty: set[int] = set()
        ingested_at = now_iso()

        for item in envelope["records"]:
            stream = item["stream"]
            stream_id = stream + ("/" + item["source"] if "source" in item else "")
            offset = item["offset"]
            try:
                norm = schema.normalize(stream, _decode(item.get("data")), retain_names)
            except schema.Reject as rej:
                rejections[rej.code] += 1
                continue
            if horizon is not None and norm.observed_us < horizon:
                rejections["older_than_retention"] += 1
                continue
            for name in norm.unknown_fields:
                diagnostics[(stream, name)] += 1
            event_id = str(uuid.uuid5(NAMESPACE, f"{workspace_id}|{sensor_id}|{epoch}|{stream_id}|{offset}"))
            chash = schema.content_hash(norm)
            existing = conn.execute(
                "SELECT content_hash FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing is not None:
                if existing["content_hash"] == chash:
                    duplicates += 1
                else:
                    rejections["transport_key_conflict"] += 1
                continue
            conn.execute(
                """INSERT INTO events(event_id, workspace_id, sensor_id, source_epoch, stream_id,
                   source_offset, source_kind, record_type, source_schema, observed_us, observed_at,
                   ingested_at, duration_us, src_ip, src_port, dst_ip, dst_port, transport, app_proto,
                   community_id, source_flow_id, quality_flags, details, content_hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event_id, workspace_id, sensor_id, epoch, stream_id, offset, stream,
                 norm.record_type, schema.STREAMS[stream], norm.observed_us,
                 schema.iso_us(norm.observed_us), ingested_at, norm.duration_us, norm.src_ip,
                 norm.src_port, norm.dst_ip, norm.dst_port, norm.transport, norm.app_proto,
                 norm.community_id, norm.source_flow_id, json.dumps(sorted(norm.quality_flags)),
                 schema.canonical_json(norm.details), chash),
            )
            accepted += 1
            dirty.add(norm.observed_us - norm.observed_us % BUCKET_US)
            if stream == "zeek.capture_loss" and norm.duration_us:
                # a health sample covers [ts - ts_delta, ts): every bucket it touches changes coverage
                start = norm.observed_us - norm.duration_us
                for b in range(start - start % BUCKET_US, norm.observed_us, BUCKET_US):
                    dirty.add(b)

        for (kind, name), count in diagnostics.items():
            conn.execute(
                """INSERT INTO schema_diagnostics(workspace_id, source_kind, field_name, count)
                   VALUES (?,?,?,?) ON CONFLICT(workspace_id, source_kind, field_name)
                   DO UPDATE SET count = count + excluded.count""",
                (workspace_id, kind, name, count),
            )
        for bucket in dirty:
            conn.execute(
                """INSERT INTO window_dirty(workspace_id, sensor_id, bucket_start_us, revision)
                   VALUES (?,?,?,1) ON CONFLICT(workspace_id, sensor_id, bucket_start_us)
                   DO UPDATE SET revision = revision + 1""",
                (workspace_id, sensor_id, bucket),
            )
        codes = dict(sorted(rejections.items()))
        conn.execute(
            """INSERT INTO batches(sensor_id, epoch, batch_id, digest, accepted_count, duplicate_count,
               rejected_count, rejection_codes, import_id, received_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (sensor_id, epoch, batch_id, digest, accepted, duplicates, sum(codes.values()),
             json.dumps(codes), import_id, ingested_at),
        )
        conn.execute("UPDATE sensors SET last_seen = ? WHERE id = ?", (ingested_at, sensor_id))

    return {"batch_id": batch_id, "digest": digest, "accepted": accepted, "duplicate": False,
            "duplicate_records": duplicates, "rejected": sum(codes.values()),
            "rejection_codes": codes, "durable": True,
            "unknown_fields": sorted({f"{k}:{n}" for k, n in diagnostics})}


def retention_horizon_us(conn: sqlite3.Connection, workspace_id: str, retention_days: int,
                         clock: str) -> int | None:
    """Oldest observation time still inside retention.

    ``clock = 'data'`` (the default for synthetic and replayed datasets) measures retention back from the
    newest stored observation, so a replayed capture from last spring is not purged on arrival.
    ``clock = 'wall'`` measures from now, as a live deployment would.
    """
    if clock == "wall":
        import time
        ref = int(time.time() * 1_000_000)
    else:
        ref = conn.execute(
            "SELECT MAX(observed_us) FROM events WHERE workspace_id = ?", (workspace_id,)).fetchone()[0]
        if ref is None:
            return None
    return ref - retention_days * 86_400 * 1_000_000


# --------------------------------------------------------------------------- offline import

def stream_for(filename: str) -> str | None:
    for pattern, stream in FILE_STREAMS:
        if pattern.match(filename):
            return stream
    return None


def read_directory(directory: str | Path) -> list[tuple[str, bytes]]:
    directory = Path(directory)
    if not directory.is_dir():
        raise FileNotFoundError(f"not a directory: {directory}")
    files = []
    for path in sorted(p for p in directory.iterdir() if p.is_file()):
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"{path.name} is larger than the {MAX_FILE // 2**20} MiB import limit")
        files.append((path.name, path.read_bytes()))
    return files


def import_directory(conn: sqlite3.Connection, workspace_id: str, directory: str | Path, *,
                     label: str | None = None, rerun: bool = False, actor: str = "cli") -> dict:
    """Import Zeek JSON / Suricata EVE files from one directory through the batch path."""
    return import_files(conn, workspace_id, read_directory(directory), label=label or Path(directory).name,
                        rerun=rerun, actor=actor)


def plan_import(workspace_id: str, files: list[tuple[str, bytes]], *, rerun: bool = False) -> dict:
    """Decide streams, the manifest hash and the dataset epoch for a set of files, without committing."""
    accepted, skipped, manifest = [], [], []
    for name, data in sorted(files):
        stream = stream_for(name)
        if stream is None:
            skipped.append(name)
            continue
        if len(data) > MAX_FILE:
            raise ValueError(f"{name} is larger than the {MAX_FILE // 2**20} MiB import limit")
        manifest.append((name, hashlib.sha256(data).hexdigest()))
        accepted.append((name, stream, data))
    if not accepted:
        raise ValueError("no supported log files found (conn/dns/ssl/capture_loss *.log, eve*.json)")
    manifest_hash = "sha256:" + hashlib.sha256(json.dumps(manifest).encode()).hexdigest()
    seed = f"import|{workspace_id}|{manifest_hash}" + (f"|rerun|{uuid.uuid4()}" if rerun else "")
    return {"files": accepted, "skipped": skipped, "manifest": manifest, "manifest_hash": manifest_hash,
            "epoch": str(uuid.uuid5(NAMESPACE, seed))}


def import_files(conn: sqlite3.Connection, workspace_id: str, files: list[tuple[str, bytes]], *,
                 label: str, rerun: bool = False, actor: str = "cli",
                 cancel_check=None) -> dict:
    """Import files as one dataset. The epoch comes from the file manifest, so importing identical files
    again is a no-op replay; ``rerun=True`` creates a distinct dataset instead.

    Job states follow the plan: queued, running, complete, partial (some records rejected), failed (nothing
    accepted) and cancelled (stopped between batches; whatever was committed stays and is marked).
    """
    plan = plan_import(workspace_id, files, rerun=rerun)
    epoch = plan["epoch"]
    sensor = sensor_row(conn, workspace_id, "offline_import")
    records = []
    for name, stream, data in plan["files"]:
        source = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:64]
        for line_no, raw in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if raw.strip():
                records.append({"stream": stream, "source": source, "offset": line_no, "data": raw})

    existing = conn.execute("SELECT status, summary FROM import_jobs WHERE id = ?", (epoch,)).fetchone()
    if existing is None or existing["status"] in ("queued", "running", "cancelled"):
        with Tx(conn):
            conn.execute(
                """INSERT INTO import_jobs(id, workspace_id, sensor_id, label, manifest_hash, status, files,
                   summary, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET status = 'running', cancel_requested = 0,
                   updated_at = excluded.updated_at""",
                (epoch, workspace_id, sensor["id"], label[:64], plan["manifest_hash"], "running",
                 json.dumps([m[0] for m in plan["manifest"]]), "{}", now_iso(), now_iso()))

    totals: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    unknown: set[str] = set()
    replayed_batches = done_batches = 0
    batches = (len(records) + MAX_RECORDS - 1) // MAX_RECORDS
    cancelled = False
    for n, start in enumerate(range(0, len(records), MAX_RECORDS), 1):
        if cancel_check is not None and cancel_check(epoch):
            cancelled = True
            break
        envelope = {"schema_version": BATCH_SCHEMA, "epoch": epoch, "batch_id": f"imp-{n:04d}",
                    "records": records[start:start + MAX_RECORDS]}
        receipt = ingest_batch(conn, workspace_id, sensor["id"], envelope, import_id=epoch)
        done_batches += 1
        if receipt["duplicate"]:
            replayed_batches += 1
            continue
        totals["accepted"] += receipt["accepted"]
        totals["duplicate_records"] += receipt["duplicate_records"]
        totals["rejected"] += receipt["rejected"]
        codes.update(receipt["rejection_codes"])
        unknown.update(receipt.get("unknown_fields", []))

    if existing is not None and existing["status"] in ("complete", "partial", "failed"):
        summary = json.loads(existing["summary"])
        summary["replays"] = summary.get("replays", 0) + 1
        summary["last_replay_batches_unchanged"] = replayed_batches
        with Tx(conn):
            conn.execute("UPDATE import_jobs SET summary = ?, updated_at = ? WHERE id = ?",
                         (json.dumps(summary), now_iso(), epoch))
            audit(conn, workspace_id, actor, "import.replay", epoch)
        return {"import_id": epoch, "replay": True, "status": existing["status"], **summary}

    summary = {
        "label": label[:64], "lines": len(records), "batches": batches, "batches_committed": done_batches,
        "accepted": totals["accepted"], "duplicate_records": totals["duplicate_records"],
        "rejected": totals["rejected"], "rejection_codes": dict(sorted(codes.items())),
        "unknown_fields": sorted(unknown), "skipped_files": plan["skipped"], "replays": 0,
        "manifest_hash": plan["manifest_hash"],
    }
    if cancelled:
        status = "cancelled"
        summary["note"] = (f"cancelled after {done_batches} of {batches} batches; committed records stay, "
                           "the rest of the dataset is missing and its minutes show as no data")
    elif totals["accepted"] == 0:
        status = "failed"
    elif totals["rejected"]:
        status = "partial"
    else:
        status = "complete"
    with Tx(conn):
        conn.execute("UPDATE import_jobs SET status = ?, summary = ?, updated_at = ? WHERE id = ?",
                     (status, json.dumps(summary), now_iso(), epoch))
        audit(conn, workspace_id, actor, f"import.{status}", epoch)
    return {"import_id": epoch, "replay": False, "status": status, **summary}
