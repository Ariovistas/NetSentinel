"""File-tailing collector with a durable local spool (plan C003 / C004).

The collector never captures packets. It tails Zeek JSON / Suricata EVE files that a sensor already writes,
and ships complete lines to the server in idempotent batches.

Durability rules:

* Lines are copied into a local SQLite spool and the file cursor (device, inode, byte offset, line number)
  advances **in the same transaction**, so a crash can repeat a line but never lose one.
* Pending lines become numbered batches in an outbox in one transaction. A batch id never changes, so a
  retry after a timeout is recognised by the server as a duplicate instead of being stored twice.
* A file that is rotated (new inode) or truncated (smaller than the cursor) starts a new source epoch, so line
  numbers never collide with the previous file's.
* Retries use capped exponential backoff with full jitter. 4xx answers other than 408/429 are not retried;
  the batch moves to a dead-letter table and the reason is reported in the heartbeat.
* When the spool passes 80 % of its capacity the collector stops reading new lines (backpressure) and says so.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sqlite3
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import __version__, ingest
from .workspace import NAMESPACE

SPOOL_DDL = """
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (
  path TEXT PRIMARY KEY, dev INTEGER NOT NULL, ino INTEGER NOT NULL, offset INTEGER NOT NULL,
  line_no INTEGER NOT NULL, epoch TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, epoch TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL,
  line_no INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  batch_id TEXT PRIMARY KEY, epoch TEXT NOT NULL, body TEXT NOT NULL, records INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL DEFAULT 0, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS dead_letter (
  batch_id TEXT PRIMARY KEY, status INTEGER, code TEXT, records INTEGER NOT NULL, at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""

MAX_BATCH_BYTES = 1024 * 1024
WATERMARK = 0.8


@dataclass
class Settings:
    directory: Path
    spool: Path
    server: str
    capacity: int = 200_000
    max_records: int = ingest.MAX_RECORDS
    max_bytes: int = MAX_BATCH_BYTES
    base_delay: float = 0.5
    max_delay: float = 60.0


class Spool:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=5)
        self.conn.row_factory = sqlite3.Row
        if str(path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
            os.chmod(self.path, 0o600)
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.executescript(SPOOL_DDL)

    def tx(self):
        conn = self.conn

        class _Tx:
            def __enter__(self):
                conn.execute("BEGIN IMMEDIATE")
                return conn

            def __exit__(self, exc_type, exc, tb):
                conn.execute("COMMIT" if exc_type is None else "ROLLBACK")
                return False
        return _Tx()

    def get(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM config WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set(self, key: str, value: str) -> None:
        self.conn.execute("INSERT INTO config(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                          " value = excluded.value", (key, value))

    def bump(self, name: str, by: int = 1) -> None:
        self.conn.execute("INSERT INTO counters(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET"
                          " value = value + excluded.value", (name, by))

    def counter(self, name: str) -> int:
        row = self.conn.execute("SELECT value FROM counters WHERE name = ?", (name,)).fetchone()
        return row["value"] if row else 0

    def depth(self) -> int:
        pend = self.conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0]
        out = self.conn.execute("SELECT COALESCE(SUM(records), 0) FROM outbox").fetchone()[0]
        return pend + out


def config_fingerprint(settings: Settings) -> str:
    body = json.dumps({"directory": str(settings.directory.resolve()), "capacity": settings.capacity,
                       "max_records": settings.max_records, "version": __version__}, sort_keys=True)
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _epoch(sensor: str, path: str, dev: int, ino: int, generation: int) -> str:
    return str(uuid.uuid5(NAMESPACE, f"collector|{sensor}|{path}|{dev}|{ino}|{generation}"))


class Collector:
    def __init__(self, settings: Settings, *, client=None, sleep: Callable[[float], None] = time.sleep,
                 rnd: random.Random | None = None, clock: Callable[[], float] = time.time):
        self.s = settings
        self.spool = Spool(settings.spool)
        self.client = client
        self.sleep = sleep
        self.rnd = rnd or random.Random()
        self.clock = clock
        self.status = "starting"

    # ------------------------------------------------------------------ credentials
    @property
    def token(self) -> str | None:
        return self.spool.get("sensor_token")

    def enroll(self, code: str) -> dict:
        resp = self._http().post("/v1/sensors/enroll", json={
            "code": code, "config_fingerprint": config_fingerprint(self.s)})
        body = resp.json()
        if resp.status_code != 200:
            raise RuntimeError(f"enrollment failed: {body.get('code')}: {body.get('message')}")
        with self.spool.tx():
            self.spool.set("sensor_token", body["sensor_token"])
            self.spool.set("sensor_id", body["sensor_id"])
        return {"sensor_id": body["sensor_id"], "scope_mode": body.get("scope_mode")}

    def _http(self):
        if self.client is None:
            import httpx
            self.client = httpx.Client(base_url=self.s.server, timeout=30)
        return self.client

    def _auth(self) -> dict:
        if not self.token:
            raise RuntimeError("not enrolled: run `netsentinel collect --enroll CODE` first")
        return {"Authorization": f"Bearer {self.token}"}

    # ------------------------------------------------------------------ reading
    def scan(self) -> dict:
        """Read complete new lines from every matching file into the spool."""
        if self.spool.depth() >= self.s.capacity * WATERMARK:
            self.status = "backpressure"
            return {"read": 0, "status": self.status}
        sensor = self.spool.get("sensor_id") or "unenrolled"
        read = rotated = truncated = 0
        for path in sorted(p for p in self.s.directory.iterdir() if p.is_file()):
            stream = ingest.stream_for(path.name)
            if not stream:
                continue
            st = path.stat()
            cur = self.spool.conn.execute("SELECT * FROM cursors WHERE path = ?", (path.name,)).fetchone()
            generation = int(self.spool.get(f"gen:{path.name}") or 0)
            if cur is None:
                offset, line_no, epoch = 0, 0, _epoch(sensor, path.name, st.st_dev, st.st_ino, generation)
            elif (cur["dev"], cur["ino"]) != (st.st_dev, st.st_ino) or st.st_size < cur["offset"]:
                if (cur["dev"], cur["ino"]) != (st.st_dev, st.st_ino):
                    rotated += 1
                else:
                    truncated += 1
                generation += 1
                offset, line_no = 0, 0
                epoch = _epoch(sensor, path.name, st.st_dev, st.st_ino, generation)
            else:
                offset, line_no, epoch = cur["offset"], cur["line_no"], cur["epoch"]
            if st.st_size == offset and cur is not None and epoch == cur["epoch"]:
                continue
            room = int(self.s.capacity * WATERMARK) - self.spool.depth()
            with open(path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read(min(st.st_size - offset, 8 * 1024 * 1024))
            end = chunk.rfind(b"\n")
            if end < 0:
                continue  # no complete line yet
            lines = chunk[:end + 1].split(b"\n")[:-1]
            if len(lines) > room:
                lines = lines[:max(room, 0)]
                self.status = "backpressure"
            consumed = sum(len(x) + 1 for x in lines)
            rows = []
            for raw in lines:
                line_no += 1
                text = raw.decode("utf-8", errors="replace").rstrip("\r")
                if text.strip():
                    rows.append((epoch, stream, path.name[:64], line_no, text))
            with self.spool.tx():
                self.spool.conn.executemany(
                    "INSERT INTO pending(epoch, stream, source, line_no, data) VALUES (?,?,?,?,?)", rows)
                self.spool.conn.execute(
                    """INSERT INTO cursors(path, dev, ino, offset, line_no, epoch, updated_at)
                       VALUES (?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET dev = excluded.dev,
                       ino = excluded.ino, offset = excluded.offset, line_no = excluded.line_no,
                       epoch = excluded.epoch, updated_at = excluded.updated_at""",
                    (path.name, st.st_dev, st.st_ino, offset + consumed, line_no, epoch, self.clock()))
                self.spool.set(f"gen:{path.name}", str(generation))
                self.spool.bump("records_read", len(rows))
            read += len(rows)
        if self.status != "backpressure":
            self.status = "running"
        return {"read": read, "rotated": rotated, "truncated": truncated, "status": self.status}

    # ------------------------------------------------------------------ batching and sending
    def seal(self) -> int:
        """Turn pending lines into numbered outbox batches (one epoch per batch)."""
        sealed = 0
        while True:
            first = self.spool.conn.execute("SELECT epoch FROM pending ORDER BY seq LIMIT 1").fetchone()
            if first is None:
                return sealed
            rows = self.spool.conn.execute(
                "SELECT * FROM pending WHERE epoch = ? ORDER BY seq LIMIT ?",
                (first["epoch"], self.s.max_records)).fetchall()
            take, size = [], 0
            for r in rows:
                size += len(r["data"]) + 64
                if take and size > self.s.max_bytes:
                    break
                take.append(r)
            batch_id = f"c{take[0]['seq']:012d}-{len(take):03d}"
            body = {"schema_version": ingest.BATCH_SCHEMA, "epoch": first["epoch"], "batch_id": batch_id,
                    "records": [{"stream": r["stream"], "source": r["source"], "offset": r["line_no"],
                                 "data": r["data"]} for r in take]}
            with self.spool.tx():
                self.spool.conn.execute(
                    "INSERT INTO outbox(batch_id, epoch, body, records, created_at) VALUES (?,?,?,?,?)",
                    (batch_id, first["epoch"], json.dumps(body, separators=(",", ":")), len(take), self.clock()))
                self.spool.conn.execute("DELETE FROM pending WHERE seq BETWEEN ? AND ? AND epoch = ?",
                                        (take[0]["seq"], take[-1]["seq"], first["epoch"]))
            sealed += 1

    def backoff(self, attempts: int) -> float:
        cap = min(self.s.max_delay, self.s.base_delay * (2 ** max(attempts - 1, 0)))
        return self.rnd.uniform(0, cap)

    def send(self) -> dict:
        sent = duplicates = dead = 0
        retry_after = None
        now = self.clock()
        headers = {**self._auth(), "Content-Type": "application/json"}  # refuse early when not enrolled
        for row in self.spool.conn.execute("SELECT * FROM outbox ORDER BY created_at, batch_id").fetchall():
            if row["next_try"] > now:
                retry_after = row["next_try"] - now
                break
            try:
                resp = self._http().post("/v1/sensor/batches", content=row["body"], headers=headers)
                status, body = resp.status_code, resp.json()
            except Exception as err:  # network errors: keep the batch, back off
                status, body = None, {"code": type(err).__name__}
            if status == 200:
                with self.spool.tx():
                    self.spool.conn.execute("DELETE FROM outbox WHERE batch_id = ?", (row["batch_id"],))
                    self.spool.bump("batches_sent")
                    self.spool.bump("records_rejected", int(body.get("rejected", 0)))
                sent += 1
                duplicates += bool(body.get("duplicate"))
                continue
            if status is not None and 400 <= status < 500 and status not in (408, 429):
                with self.spool.tx():
                    self.spool.conn.execute(
                        "INSERT OR REPLACE INTO dead_letter(batch_id, status, code, records, at) VALUES (?,?,?,?,?)",
                        (row["batch_id"], status, str(body.get("code"))[:64], row["records"], self.clock()))
                    self.spool.conn.execute("DELETE FROM outbox WHERE batch_id = ?", (row["batch_id"],))
                dead += 1
                continue
            attempts = row["attempts"] + 1
            delay = self.backoff(attempts)
            with self.spool.tx():
                self.spool.conn.execute("UPDATE outbox SET attempts = ?, next_try = ? WHERE batch_id = ?",
                                        (attempts, self.clock() + delay, row["batch_id"]))
                self.spool.bump("send_failures")
            self.status = "retrying"
            retry_after = delay
            break
        return {"sent": sent, "duplicates": duplicates, "dead_lettered": dead, "retry_after": retry_after,
                "queued_batches": self.spool.conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]}

    def heartbeat(self) -> dict:
        body = {"spool_depth": self.spool.depth(), "spool_capacity": self.s.capacity,
                "status": self.status, "records_read": self.spool.counter("records_read"),
                "gaps_reported": self.spool.conn.execute("SELECT COUNT(*) FROM dead_letter").fetchone()[0],
                "collector_version": __version__}
        try:
            resp = self._http().post("/v1/sensor/heartbeat", json=body, headers=self._auth())
            return {"ok": resp.status_code == 200, **body}
        except Exception:
            return {"ok": False, **body}

    def run_once(self) -> dict:
        scan = self.scan()
        sealed = self.seal()
        sent = self.send()
        return {**scan, "sealed": sealed, **sent}

    def run(self, *, interval: float = 2.0, iterations: int | None = None, heartbeat_every: float = 30.0) -> None:
        last_hb = 0.0
        n = 0
        while iterations is None or n < iterations:
            result = self.run_once()
            if self.clock() - last_hb >= heartbeat_every:
                self.heartbeat()
                last_hb = self.clock()
            n += 1
            if result.get("read") or result.get("sent"):
                print(f"collector: read {result['read']}, sent {result['sent']} batch(es), "
                      f"queued {result['queued_batches']}, status {self.status}", flush=True)
            self.sleep(result["retry_after"] if result.get("retry_after") else interval)
