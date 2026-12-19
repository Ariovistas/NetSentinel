"""Versioned per-asset feature windows and the dirty-window worker (plan C011).

Feature version ``fv1``: UTC half-open 60 s buckets, flows attributed to the minute they started
(long flows look bursty; that is documented, not hidden). One accounting source per feature:

=====================  ==================================================  =====================
feature                definition                                          unknown when
=====================  ==================================================  =====================
conns                  Zeek conn records started in the minute             never (0 is measured)
orig_bytes/resp_bytes  sum of *known* byte counters                        every conn lacks bytes
bytes_unknown          conn records whose byte counters are missing        never
unique_peers           distinct responder addresses                        never
unique_dst_ports       distinct responder ports                            never
external_peers         distinct responders outside the lab zones           never
failed_frac            share of conns in a failed state (S0, REJ, ...)     no conn has a state
dns_queries            Zeek dns records from the asset                     never
nxdomain_frac          share of those answered NXDOMAIN                    no DNS query
long_label_queries     queries whose first label is 30+ characters         names withheld
tls_sessions           Zeek ssl records from the asset                     never
=====================  ==================================================  =====================

Unknown is stored as ``null`` and never as zero. Coverage (from :mod:`analysis`) is stored with
every window so later stages can refuse to learn from or score degraded minutes.

The worker consumes ``window_dirty`` markers. It publishes a bucket only if the markers it read are
unchanged at commit time; a late record that lands meanwhile bumps the revision and the stale result
is dropped and recomputed on the next run (plan T011-C).
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from collections.abc import Callable

from . import analysis
from .schema import iso_us
from .store import Tx
from .workspace import now_iso

FEATURE_VERSION = "fv1"
FEATURES = ["conns", "orig_bytes", "resp_bytes", "bytes_unknown", "unique_peers", "unique_dst_ports",
            "external_peers", "failed_frac", "dns_queries", "nxdomain_frac", "long_label_queries",
            "tls_sessions"]
FAILED_STATES = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}
WATERMARK_US = 120_000_000
LONG_LABEL = 30
BUCKET_US = analysis.BUCKET_US


def data_clock(conn: sqlite3.Connection, ws: str) -> int | None:
    """Newest observation time in the workspace (the clock used for watermarks on replayed data)."""
    row = conn.execute(
        "SELECT MAX(observed_us) m FROM events WHERE workspace_id = ? AND source_kind != 'zeek.capture_loss'",
        (ws,)).fetchone()
    return row["m"]


def compute(conn: sqlite3.Connection, ws: str, buckets: list[int]) -> dict[int, dict[str, dict]]:
    """Feature vectors for every lab-zone asset active in the given buckets."""
    if not buckets:
        return {}
    wanted = set(buckets)
    lo, hi = min(buckets), max(buckets) + BUCKET_US
    acc: dict[int, dict[str, dict]] = defaultdict(dict)

    def slot(b: int, ip: str) -> dict:
        s = acc[b].get(ip)
        if s is None:
            s = acc[b][ip] = {"conns": 0, "orig": 0, "resp": 0, "orig_known": 0, "bytes_unknown": 0,
                              "peers": set(), "ports": set(), "ext": set(), "failed": 0, "stated": 0,
                              "dns": 0, "nx": 0, "long": 0, "names_withheld": 0, "tls": 0}
        return s

    rows = conn.execute(
        """SELECT source_kind, observed_us, src_ip, dst_ip, dst_port, quality_flags, details FROM events
           WHERE workspace_id = ? AND observed_us >= ? AND observed_us < ?
             AND source_kind IN ('zeek.conn', 'zeek.dns', 'zeek.ssl') AND src_ip IS NOT NULL""",
        (ws, lo, hi))
    for r in rows:
        b = r["observed_us"] - r["observed_us"] % BUCKET_US
        if b not in wanted or analysis.zone(r["src_ip"]) != "lab":
            continue
        s = slot(b, r["src_ip"])
        d = json.loads(r["details"])
        if r["source_kind"] == "zeek.conn":
            s["conns"] += 1
            ob, rb = d.get("orig_bytes"), d.get("resp_bytes")
            if ob is None or rb is None:
                s["bytes_unknown"] += 1
            if ob is not None:
                s["orig"] += ob
                s["orig_known"] += 1
            if rb is not None:
                s["resp"] += rb
            if r["dst_ip"]:
                s["peers"].add(r["dst_ip"])
                if analysis.zone(r["dst_ip"]) == "external":
                    s["ext"].add(r["dst_ip"])
            if r["dst_port"] is not None:
                s["ports"].add(r["dst_port"])
            if d.get("conn_state"):
                s["stated"] += 1
                s["failed"] += d["conn_state"] in FAILED_STATES
        elif r["source_kind"] == "zeek.dns":
            s["dns"] += 1
            s["nx"] += d.get("rcode") == "NXDOMAIN"
            query = d.get("query")
            if query is None:
                s["names_withheld"] += "name_withheld_by_policy" in r["quality_flags"]
            elif len(query.split(".")[0]) >= LONG_LABEL:
                s["long"] += 1
        else:
            s["tls"] += 1

    out: dict[int, dict[str, dict]] = {}
    for b, assets in acc.items():
        out[b] = {}
        for ip, s in assets.items():
            known_bytes = s["conns"] - s["bytes_unknown"] > 0 or s["conns"] == 0
            out[b][ip] = {
                "conns": s["conns"],
                "orig_bytes": s["orig"] if known_bytes else None,
                "resp_bytes": s["resp"] if known_bytes else None,
                "bytes_unknown": s["bytes_unknown"],
                "unique_peers": len(s["peers"]),
                "unique_dst_ports": len(s["ports"]),
                "external_peers": len(s["ext"]),
                "failed_frac": round(s["failed"] / s["stated"], 4) if s["stated"] else None,
                "dns_queries": s["dns"],
                "nxdomain_frac": round(s["nx"] / s["dns"], 4) if s["dns"] else None,
                "long_label_queries": None if s["names_withheld"] else s["long"],
                "tls_sessions": s["tls"],
            }
    return out


def run_worker(conn: sqlite3.Connection, ws: str, *, max_buckets: int = 5000,
               before_commit: Callable[[int], None] | None = None) -> dict:
    """Recompute feature windows for dirty buckets. Safe to run repeatedly or concurrently."""
    dirty = conn.execute(
        """SELECT sensor_id, bucket_start_us b, revision FROM window_dirty
           WHERE workspace_id = ? AND revision > processed_revision ORDER BY b LIMIT ?""",
        (ws, max_buckets * 4)).fetchall()
    read: dict[int, dict[str, int]] = defaultdict(dict)
    for r in dirty:
        read[r["b"]][r["sensor_id"]] = r["revision"]
    buckets = sorted(read)[:max_buckets]
    published = stale = 0
    if buckets:
        vectors = compute(conn, ws, buckets)
        cov = analysis.coverage_map(conn, ws, min(buckets), max(buckets) + BUCKET_US)
        clock = data_clock(conn, ws) or 0
        for b in buckets:
            if before_commit is not None:
                before_commit(b)
            with Tx(conn):
                current = {r["sensor_id"]: r["revision"] for r in conn.execute(
                    "SELECT sensor_id, revision FROM window_dirty WHERE workspace_id = ? AND bucket_start_us = ?",
                    (ws, b))}
                if any(current.get(s) != rev for s, rev in read[b].items()):
                    stale += 1  # a late record arrived while computing; leave it dirty for the next run
                    continue
                coverage = cov.get(b, {}).get("coverage", "no_data")
                final = int(b + BUCKET_US + WATERMARK_US <= clock)
                input_revision = sum(current.values())
                at = now_iso()
                conn.execute("DELETE FROM feature_windows WHERE workspace_id = ? AND bucket_start_us = ?"
                             " AND feature_version = ?", (ws, b, FEATURE_VERSION))
                conn.executemany(
                    """INSERT INTO feature_windows(workspace_id, asset, bucket_start_us, feature_version,
                       input_revision, coverage, final, vector, computed_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                    [(ws, ip, b, FEATURE_VERSION, input_revision, coverage, final,
                      json.dumps(vec, sort_keys=True), at) for ip, vec in vectors.get(b, {}).items()])
                for sensor, rev in read[b].items():
                    conn.execute(
                        "UPDATE window_dirty SET processed_revision = ? WHERE workspace_id = ? AND sensor_id = ?"
                        " AND bucket_start_us = ?", (rev, ws, sensor, b))
                published += 1
    remaining = conn.execute(
        "SELECT COUNT(*) FROM window_dirty WHERE workspace_id = ? AND revision > processed_revision",
        (ws,)).fetchone()[0]
    with Tx(conn):
        conn.execute(
            """INSERT INTO worker_state(workspace_id, last_run_at, runs, windows_published, stale_skips)
               VALUES (?,?,1,?,?) ON CONFLICT(workspace_id) DO UPDATE SET last_run_at = excluded.last_run_at,
               runs = runs + 1, windows_published = windows_published + excluded.windows_published,
               stale_skips = stale_skips + excluded.stale_skips""",
            (ws, now_iso(), published, stale))
    return {"buckets_published": published, "stale_skips": stale, "dirty_remaining": remaining}


def load_windows(conn: sqlite3.Connection, ws: str, *, asset: str | None = None, lo: int | None = None,
                 hi: int | None = None, version: str = FEATURE_VERSION) -> list[dict]:
    sql = ["SELECT * FROM feature_windows WHERE workspace_id = ? AND feature_version = ?"]
    args: list = [ws, version]
    if asset:
        sql.append("AND asset = ?")
        args.append(asset)
    if lo is not None:
        sql.append("AND bucket_start_us >= ?")
        args.append(lo)
    if hi is not None:
        sql.append("AND bucket_start_us < ?")
        args.append(hi)
    sql.append("ORDER BY bucket_start_us, asset")
    return [{"asset": r["asset"], "bucket_start_us": r["bucket_start_us"], "bucket_start": iso_us(r["bucket_start_us"]),
             "coverage": r["coverage"], "final": bool(r["final"]), "input_revision": r["input_revision"],
             "feature_version": r["feature_version"], "features": json.loads(r["vector"])}
            for r in conn.execute(" ".join(sql), args)]
