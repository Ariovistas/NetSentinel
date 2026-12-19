"""Coverage-aware windows, passive asset inventory and observed topology (plan C006 / C009-C011, beta).

Accounting source: Zeek ``conn`` records only, attributed to the 60 s UTC bucket of the flow start
(long flows look bursty; that is a documented property, not a bug). Bytes are summed only where they
are known; records with unknown bytes are counted separately instead of being treated as zero.

Coverage per bucket comes from Zeek ``capture_loss`` samples, which cover ``[ts - ts_delta, ts)``:

* ``ok``        a health sample covers the bucket and reports no loss (a zero here is a measured zero)
* ``degraded``  a covering sample reports loss
* ``unknown``   there are events but no health sample, so completeness can't be judged
* ``no_data``   no events and no health sample: not the same thing as zero traffic
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from collections import defaultdict

BUCKET_US = 60_000_000
MAX_RANGE_US = 7 * 86_400 * 1_000_000
LAB_NETWORKS = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::/32")]
COVERAGE_RANK = {"ok": 0, "unknown": 1, "degraded": 2, "no_data": 3}


def zone(ip: str | None) -> str:
    if not ip:
        return "unknown"
    addr = ipaddress.ip_address(ip)
    return "lab" if any(addr in net for net in LAB_NETWORKS) else "external"


def data_range(conn: sqlite3.Connection, ws: str) -> tuple[int, int] | None:
    row = conn.execute(
        """SELECT MIN(observed_us) lo, MAX(CASE WHEN source_kind = 'zeek.capture_loss'
             THEN observed_us - 1 ELSE observed_us END) hi FROM events WHERE workspace_id = ?""", (ws,)
    ).fetchone()
    if row["lo"] is None:
        return None
    lo = row["lo"] - row["lo"] % BUCKET_US
    hi = row["hi"] - row["hi"] % BUCKET_US + BUCKET_US
    return lo, hi


def snapshot_version(conn: sqlite3.Connection, ws: str) -> int:
    row = conn.execute("SELECT COALESCE(MAX(seq), 0) v FROM events WHERE workspace_id = ?", (ws,)).fetchone()
    return row["v"]


def clamp_range(conn, ws, lo: int | None, hi: int | None) -> tuple[int, int] | None:
    full = data_range(conn, ws)
    if full is None and (lo is None or hi is None):
        return None
    lo = full[0] if lo is None else lo - lo % BUCKET_US
    hi = full[1] if hi is None else hi
    if hi <= lo:
        raise ValueError("time range is empty")
    if hi - lo > MAX_RANGE_US:
        raise ValueError("time range is longer than seven days")
    return lo, hi


def coverage_map(conn: sqlite3.Connection, ws: str, lo: int, hi: int) -> dict[int, dict]:
    """Coverage status per bucket, combined across sensors (worst status wins)."""
    sensors = [r["sensor_id"] for r in conn.execute(
        "SELECT DISTINCT sensor_id FROM events WHERE workspace_id = ? AND observed_us >= ? AND observed_us < ?",
        (ws, lo - 3600 * 1_000_000, hi + 3600 * 1_000_000))]
    buckets = range(lo, hi, BUCKET_US)
    result = {b: {"coverage": "no_data", "loss_pct": None, "sensors": {}} for b in buckets}
    for sensor in sensors:
        samples = conn.execute(
            """SELECT observed_us, duration_us, json_extract(details, '$.percent_lost') pct FROM events
               WHERE workspace_id = ? AND sensor_id = ? AND source_kind = 'zeek.capture_loss'
               AND observed_us > ? AND observed_us - duration_us < ?""",
            (ws, sensor, lo, hi),
        ).fetchall()
        active = {r["b"] for r in conn.execute(
            """SELECT DISTINCT observed_us - (observed_us % ?) b FROM events WHERE workspace_id = ?
               AND sensor_id = ? AND source_kind != 'zeek.capture_loss' AND observed_us >= ? AND observed_us < ?""",
            (BUCKET_US, ws, sensor, lo, hi))}
        for b in buckets:
            covering = [s["pct"] for s in samples
                        if s["observed_us"] - s["duration_us"] < b + BUCKET_US and s["observed_us"] > b]
            if covering:
                loss = max(covering)
                status = "degraded" if loss > 0 else "ok"
            else:
                loss = None
                status = "unknown" if b in active else "no_data"
            result[b]["sensors"][sensor] = status
            if loss is not None:
                prev = result[b]["loss_pct"]
                result[b]["loss_pct"] = loss if prev is None else max(prev, loss)
    for info in result.values():
        if info["sensors"]:
            info["coverage"] = max(info["sensors"].values(), key=COVERAGE_RANK.__getitem__)
    return result


def windows(conn: sqlite3.Connection, ws: str, lo: int, hi: int) -> list[dict]:
    agg = {r["b"]: r for r in conn.execute(
        """SELECT observed_us - (observed_us % ?) b, COUNT(*) conns,
             SUM(json_extract(details, '$.orig_bytes')) orig_bytes,
             SUM(json_extract(details, '$.resp_bytes')) resp_bytes,
             SUM(CASE WHEN json_extract(details, '$.orig_bytes') IS NULL
                       OR json_extract(details, '$.resp_bytes') IS NULL THEN 1 ELSE 0 END) unknown_bytes,
             COUNT(DISTINCT dst_ip) peers, COUNT(DISTINCT dst_port) ports,
             COUNT(DISTINCT src_ip) sources
           FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn'
             AND observed_us >= ? AND observed_us < ? GROUP BY b""",
        (BUCKET_US, ws, lo, hi))}
    alerts = {r["b"]: r["n"] for r in conn.execute(
        """SELECT observed_us - (observed_us % ?) b, COUNT(*) n FROM events WHERE workspace_id = ?
           AND source_kind = 'suricata.eve' AND record_type = 'alert' AND observed_us >= ? AND observed_us < ?
           GROUP BY b""", (BUCKET_US, ws, lo, hi))}
    revisions = {r["b"]: r["rev"] for r in conn.execute(
        """SELECT bucket_start_us b, MAX(revision) rev FROM window_dirty WHERE workspace_id = ?
           AND bucket_start_us >= ? AND bucket_start_us < ? GROUP BY b""", (ws, lo, hi))}
    cov = coverage_map(conn, ws, lo, hi)
    out = []
    for b in range(lo, hi, BUCKET_US):
        row = agg.get(b)
        conns = row["conns"] if row else 0
        coverage = cov[b]["coverage"]
        out.append({
            "bucket_start": _iso_min(b),
            "bucket_start_us": b,
            "conns": conns,
            # A zero is only "measured" when health telemetry says the sensor was watching.
            "measured_zero": conns == 0 and coverage == "ok",
            "orig_bytes": (row["orig_bytes"] or 0) if row else 0,
            "resp_bytes": (row["resp_bytes"] or 0) if row else 0,
            "bytes_unknown_conns": row["unknown_bytes"] if row else 0,
            "unique_peers": row["peers"] if row else 0,
            "unique_dst_ports": row["ports"] if row else 0,
            "active_sources": row["sources"] if row else 0,
            "alerts": alerts.get(b, 0),
            "coverage": coverage,
            "loss_pct": cov[b]["loss_pct"],
            "revision": revisions.get(b, 0),
        })
    return out


def assets(conn: sqlite3.Connection, ws: str, lo: int, hi: int) -> list[dict]:
    """Passive inventory: every address seen, with time-bound evidence. Not an ownership claim."""
    stats: dict[str, dict] = defaultdict(lambda: {
        "first_us": None, "last_us": None, "as_originator": 0, "as_responder": 0,
        "peers": set(), "services": set(), "names": set(), "alerts": 0, "evidence": set()})

    def touch(ip, us, kind):
        s = stats[ip]
        s["first_us"] = us if s["first_us"] is None else min(s["first_us"], us)
        s["last_us"] = us if s["last_us"] is None else max(s["last_us"], us)
        s["evidence"].add(kind)
        return s

    for r in conn.execute(
        """SELECT source_kind, record_type, observed_us, src_ip, dst_ip, app_proto, details FROM events
           WHERE workspace_id = ? AND observed_us >= ? AND observed_us < ? AND src_ip IS NOT NULL""",
        (ws, lo, hi)):
        kind = f"{r['source_kind']}:{r['record_type']}" if r["source_kind"] == "suricata.eve" else r["source_kind"]
        src = touch(r["src_ip"], r["observed_us"], kind)
        dst = touch(r["dst_ip"], r["observed_us"], kind) if r["dst_ip"] else None
        if r["source_kind"] == "zeek.conn":
            src["as_originator"] += 1
            src["peers"].add(r["dst_ip"])
            if dst is not None:
                dst["as_responder"] += 1
                dst["peers"].add(r["src_ip"])
                if r["app_proto"]:
                    dst["services"].add(r["app_proto"])
        if r["record_type"] == "alert":
            src["alerts"] += 1
        details = json.loads(r["details"])
        for key in ("query", "server_name"):
            if details.get(key):
                src["names"].add(details[key])

    out = []
    for ip, s in stats.items():
        out.append({
            "address": ip, "zone": zone(ip), "first_seen": _iso_sec(s["first_us"]),
            "last_seen": _iso_sec(s["last_us"]), "as_originator": s["as_originator"],
            "as_responder": s["as_responder"], "peers": len(s["peers"]),
            "services_offered": sorted(s["services"]), "names_looked_up": sorted(s["names"])[:10],
            "alerts_as_source": s["alerts"], "evidence_kinds": sorted(s["evidence"]),
            "identity_note": "address observed in this interval; not a permanent device identity",
        })
    out.sort(key=lambda a: (a["zone"] != "lab", -(a["as_originator"] + a["as_responder"]), a["address"]))
    return out


def topology(conn: sqlite3.Connection, ws: str, lo: int, hi: int, limit: int = 150) -> dict:
    rows = conn.execute(
        """SELECT src_ip, dst_ip, COUNT(*) n, MIN(observed_us) first_us, MAX(observed_us) last_us,
             SUM(COALESCE(json_extract(details, '$.orig_bytes'), 0) + COALESCE(json_extract(details, '$.resp_bytes'), 0)) bytes,
             GROUP_CONCAT(DISTINCT transport) transports, GROUP_CONCAT(DISTINCT dst_port) ports
           FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn' AND observed_us >= ? AND observed_us < ?
           GROUP BY src_ip, dst_ip ORDER BY n DESC, src_ip, dst_ip LIMIT ?""",
        (ws, lo, hi, limit + 1)).fetchall()
    truncated = len(rows) > limit
    edges, nodes = [], {}
    for r in rows[:limit]:
        ports = sorted({int(p) for p in (r["ports"] or "").split(",") if p != ""})
        edges.append({
            "src": r["src_ip"], "dst": r["dst_ip"], "observed_count": r["n"], "known_bytes": r["bytes"],
            "transports": sorted((r["transports"] or "").split(",")), "dst_ports": ports[:8],
            "more_ports": max(0, len(ports) - 8), "first_seen": _iso_sec(r["first_us"]),
            "last_seen": _iso_sec(r["last_us"]), "directed": True, "source": "zeek.conn",
        })
        for ip in (r["src_ip"], r["dst_ip"]):
            nodes.setdefault(ip, {"address": ip, "zone": zone(ip), "degree": 0})["degree"] += 1
    return {"nodes": sorted(nodes.values(), key=lambda n: (n["zone"], -n["degree"], n["address"])),
            "edges": edges, "truncated": truncated,
            "note": "Edges are what this sensor observed (originator to responder), not the full network."}


def _iso_min(us: int) -> str:
    from .schema import iso_us
    return iso_us(us)[:16] + ":00Z"


def _iso_sec(us: int | None) -> str | None:
    from .schema import iso_us
    return None if us is None else iso_us(us)[:19] + "Z"
