"""Event search with stable cursors, detection detail, reviews and redacted exports (plan C007 / C015 / C016)."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import sqlite3
import time
import uuid
from datetime import UTC, datetime, timedelta

from . import analysis
from .schema import canonical_json, iso_us
from .store import Tx
from .workspace import POLICY_VERSION, audit, now_iso

DISPOSITIONS = ("confirmed_concern", "benign", "inconclusive", "deferred")
DEFAULT_LIMIT, MAX_LIMIT = 100, 500
CURSOR_TTL_S = 3600
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class NotFound(Exception):
    pass


class ReviewConflict(Exception):
    def __init__(self, latest: dict):
        super().__init__("review version conflict")
        self.latest = latest


class BadCursor(Exception):
    pass


# --------------------------------------------------------------------------- events

def _event_dict(r: sqlite3.Row) -> dict:
    return {
        "event_id": r["event_id"], "observed_at": r["observed_at"], "ingested_at": r["ingested_at"],
        "source_kind": r["source_kind"], "record_type": r["record_type"], "source_schema": r["source_schema"],
        "transport": r["transport"], "app_proto": r["app_proto"], "src_ip": r["src_ip"],
        "src_port": r["src_port"], "dst_ip": r["dst_ip"], "dst_port": r["dst_port"],
        "duration_us": r["duration_us"], "community_id": r["community_id"],
        "source_flow_id": r["source_flow_id"], "quality_flags": json.loads(r["quality_flags"]),
        "details": json.loads(r["details"]),
        "provenance": {"sensor_id": r["sensor_id"], "epoch": r["source_epoch"], "stream": r["stream_id"],
                       "offset": r["source_offset"], "content_hash": r["content_hash"]},
    }


def _sign(secret: bytes, payload: dict) -> str:
    body = base64.urlsafe_b64encode(canonical_json(payload).encode()).decode().rstrip("=")
    mac = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{body}.{mac}"


def _unsign(secret: bytes, token: str) -> dict:
    try:
        body, mac = token.rsplit(".", 1)
    except ValueError:
        raise BadCursor() from None
    expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(mac, expected):
        raise BadCursor()
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if payload.get("x", 0) < time.time():
        raise BadCursor()
    return payload


def search_events(conn: sqlite3.Connection, ws: str, secret: bytes, *, lo: int | None = None,
                  hi: int | None = None, kind: str | None = None, ip: str | None = None,
                  app_proto: str | None = None, limit: int = DEFAULT_LIMIT,
                  cursor: str | None = None) -> dict:
    limit = max(1, min(limit, MAX_LIMIT))
    rng = analysis.clamp_range(conn, ws, lo, hi)
    if rng is None:
        return {"items": [], "next_cursor": None, "snapshot_version": 0}
    lo, hi = rng
    filters = {"ws": ws, "lo": lo, "hi": hi, "kind": kind, "ip": ip, "app": app_proto}
    fdigest = hashlib.sha256(canonical_json(filters).encode()).hexdigest()[:16]
    if cursor:
        c = _unsign(secret, cursor)
        if c["f"] != fdigest:
            raise BadCursor()
        snapshot, after = c["s"], (c["o"], c["e"])
    else:
        snapshot, after = analysis.snapshot_version(conn, ws), None

    sql = ["SELECT * FROM events WHERE workspace_id = ? AND seq <= ? AND observed_us >= ? AND observed_us < ?"]
    args: list = [ws, snapshot, lo, hi]
    if kind:
        sql.append("AND (source_kind = ? OR record_type = ?)")
        args += [kind, kind]
    if ip:
        sql.append("AND (src_ip = ? OR dst_ip = ?)")
        args += [ip, ip]
    if app_proto:
        sql.append("AND app_proto = ?")
        args.append(app_proto)
    if after:
        sql.append("AND (observed_us > ? OR (observed_us = ? AND event_id > ?))")
        args += [after[0], after[0], after[1]]
    sql.append("ORDER BY observed_us, event_id LIMIT ?")
    args.append(limit + 1)
    rows = conn.execute(" ".join(sql), args).fetchall()
    items = [_event_dict(r) for r in rows[:limit]]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1]
        next_cursor = _sign(secret, {"f": fdigest, "s": snapshot, "o": last["observed_us"],
                                     "e": last["event_id"], "x": int(time.time()) + CURSOR_TTL_S})
    return {"items": items, "next_cursor": next_cursor, "snapshot_version": snapshot,
            "range": {"from": iso_us(lo), "to": iso_us(hi)}}


def get_event(conn: sqlite3.Connection, ws: str, event_id: str) -> dict:
    row = conn.execute("SELECT * FROM events WHERE workspace_id = ? AND event_id = ?", (ws, event_id)).fetchone()
    if row is None:
        raise NotFound(event_id)
    return _event_dict(row)


# --------------------------------------------------------------------------- detections

def _det_dict(r: sqlite3.Row) -> dict:
    return {
        "id": r["id"], "kind": r["kind"], "title": r["title"], "severity": r["severity"],
        "src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "first_seen": iso_us(r["first_us"]),
        "last_seen": iso_us(r["last_us"]), "policy_version": r["policy_version"],
        "facts": json.loads(r["facts"]), "revision": r["revision"], "status": r["status"],
        "review_version": r["review_version"],
        "evidence_state": r["evidence_state"] if "evidence_state" in r.keys() else "available",
    }


def list_detections(conn: sqlite3.Connection, ws: str, status: str | None = None) -> list[dict]:
    sql = "SELECT * FROM detections WHERE workspace_id = ?"
    args: list = [ws]
    if status:
        sql += " AND status = ?"
        args.append(status)
    sql += " ORDER BY first_us, id"
    return [_det_dict(r) for r in conn.execute(sql, args)]


def detection_detail(conn: sqlite3.Connection, ws: str, det_id: str) -> dict:
    row = conn.execute("SELECT * FROM detections WHERE workspace_id = ? AND id = ?", (ws, det_id)).fetchone()
    if row is None:
        raise NotFound(det_id)
    det = _det_dict(row)
    evidence = []
    for link in conn.execute(
        """SELECT l.role, l.method, l.confidence, e.* FROM evidence_links l JOIN events e
           ON e.event_id = l.event_id AND e.workspace_id = ? WHERE l.detection_id = ?
           ORDER BY e.observed_us, e.event_id""", (ws, det_id)):
        evidence.append({"role": link["role"], "method": link["method"], "confidence": link["confidence"],
                         "event": _event_dict(link)})
    det["evidence"] = evidence
    det["reviews"] = [dict(r) for r in conn.execute(
        "SELECT version, disposition, reason, actor, reviewed_at FROM review_history WHERE detection_id = ?"
        " ORDER BY version", (det_id,))]
    det["history"] = [{"revision": r["revision"], "evidence_digest": r["evidence_digest"],
                       "snapshot": json.loads(r["facts"]), "recorded_at": r["recorded_at"]}
                      for r in conn.execute(
                          "SELECT * FROM detection_history WHERE detection_id = ? ORDER BY revision", (det_id,))]
    rng = (row["first_us"] - row["first_us"] % analysis.BUCKET_US,
           row["last_us"] - row["last_us"] % analysis.BUCKET_US + analysis.BUCKET_US)
    cov = analysis.coverage_map(conn, ws, *rng)
    det["coverage"] = sorted({v["coverage"] for v in cov.values()}, key=analysis.COVERAGE_RANK.__getitem__)
    return det


def add_review(conn: sqlite3.Connection, ws: str, det_id: str, *, expected_version: int,
               disposition: str, reason: str, actor: str) -> dict:
    if disposition not in DISPOSITIONS:
        raise ValueError(f"disposition must be one of {', '.join(DISPOSITIONS)}")
    reason = _CTRL.sub("", reason or "").strip()
    if not 3 <= len(reason) <= 500:
        raise ValueError("a reason of 3 to 500 characters is required")
    with Tx(conn):
        row = conn.execute("SELECT * FROM detections WHERE workspace_id = ? AND id = ?", (ws, det_id)).fetchone()
        if row is None:
            raise NotFound(det_id)
        if row["review_version"] != expected_version:
            raise ReviewConflict({"review_version": row["review_version"], "status": row["status"]})
        version = row["review_version"] + 1
        conn.execute(
            "INSERT INTO review_history(detection_id, version, disposition, reason, actor, reviewed_at)"
            " VALUES (?,?,?,?,?,?)", (det_id, version, disposition, reason, actor, now_iso()))
        conn.execute("UPDATE detections SET review_version = ?, status = ? WHERE id = ?",
                     (version, disposition, det_id))
        audit(conn, ws, actor, f"detection.review.{disposition}", det_id)
    return {"detection_id": det_id, "review_version": version, "status": disposition}


# --------------------------------------------------------------------------- export

def _pseudonym(ws: str, ip: str | None) -> str | None:
    if ip is None:
        return None
    return "addr-" + hashlib.sha256(f"{ws}|{ip}".encode()).hexdigest()[:10]


def _scrub_ips(value, scrub):
    """Replace every string that parses as an IP address, at any depth."""
    if isinstance(value, dict):
        return {k: _scrub_ips(v, scrub) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_ips(v, scrub) for v in value]
    if isinstance(value, str):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value
        return scrub(value)
    return value


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def create_export(conn: sqlite3.Connection, ws: str, *, detection_ids: list[str] | None, redact: bool,
                  actor: str) -> dict:
    ids = detection_ids or [d["id"] for d in list_detections(conn, ws)]
    dets = [detection_detail(conn, ws, i) for i in ids]
    scrub = (lambda ip: _pseudonym(ws, ip)) if redact else (lambda ip: ip)
    items = []
    for d in dets:
        facts = scrub_names(_scrub_ips(d["facts"], scrub)) if redact else d["facts"]
        title = d["title"]
        for ip in (d["src_ip"], d["dst_ip"]):
            if redact and ip:
                title = title.replace(ip, scrub(ip))
        items.append({
            "detection_id": d["id"], "kind": d["kind"], "title": title, "severity": d["severity"],
            "src": scrub(d["src_ip"]), "dst": scrub(d["dst_ip"]), "first_seen": d["first_seen"],
            "last_seen": d["last_seen"], "policy_version": d["policy_version"], "revision": d["revision"],
            "status": d["status"], "coverage": d["coverage"], "facts": facts,
            "reviews": [{k: r[k] for k in ("version", "disposition", "reason", "reviewed_at")}
                        for r in d["reviews"]],
            "evidence": [{
                "event_id": e["event"]["event_id"], "role": e["role"], "method": e["method"],
                "confidence": e["confidence"], "observed_at": e["event"]["observed_at"],
                "source_kind": e["event"]["source_kind"], "record_type": e["event"]["record_type"],
                "transport": e["event"]["transport"], "src": scrub(e["event"]["src_ip"]),
                "src_port": e["event"]["src_port"], "dst": scrub(e["event"]["dst_ip"]),
                "dst_port": e["event"]["dst_port"],
                "content_hash": e["event"]["provenance"]["content_hash"],
            } for e in d["evidence"]],
        })
    content = {"schema": "ns.export.v1", "policy_version": POLICY_VERSION,
               "redaction": ("addresses pseudonymized per workspace; DNS/TLS names and raw details removed"
                             if redact else "none (admin export)"),
               "detections": items}
    digest = "sha256:" + hashlib.sha256(canonical_json(content).encode()).hexdigest()
    export_id = str(uuid.uuid4())
    created = datetime.now(UTC)
    manifest = {
        "export_id": export_id, "content_digest": digest, "detection_count": len(items),
        "evidence_count": sum(len(i["evidence"]) for i in items),
        "snapshot_version": analysis.snapshot_version(conn, ws), "redacted": redact,
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (created + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence_refs": sorted({e["event_id"] for i in items for e in i["evidence"]}),
    }
    with Tx(conn):
        conn.execute("INSERT INTO export_jobs(id, workspace_id, manifest, body, created_at, expires_at)"
                     " VALUES (?,?,?,?,?,?)", (export_id, ws, json.dumps(manifest), canonical_json(content),
                                               manifest["created_at"], manifest["expires_at"]))
        audit(conn, ws, actor, "export.create", export_id)
    return {"manifest": manifest, "content": content}


def get_export(conn: sqlite3.Connection, ws: str, export_id: str) -> dict:
    row = conn.execute("SELECT * FROM export_jobs WHERE workspace_id = ? AND id = ?", (ws, export_id)).fetchone()
    if row is None:
        raise NotFound(export_id)
    if row["expires_at"] < datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"):
        raise NotFound("expired")
    return {"manifest": json.loads(row["manifest"]), "content": json.loads(row["body"])}


def export_csv(export: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["detection_id", "kind", "title", "severity", "status", "src", "dst", "first_seen",
                "last_seen", "evidence_count"])
    for d in export["content"]["detections"]:
        w.writerow([_csv_safe(v) for v in (d["detection_id"], d["kind"], d["title"], d["severity"],
                                           d["status"], d["src"], d["dst"], d["first_seen"],
                                           d["last_seen"], len(d["evidence"]))])
    return buf.getvalue()


# --------------------------------------------------------------------------- name scrubbing for exports

NAME_KEYS = {"parent_domain", "server_names", "server_name", "query", "queries", "sample_names", "names",
             "example_names", "sni"}


def scrub_names(value):
    """Drop DNS/TLS name-bearing keys at any depth (used for redacted exports)."""
    if isinstance(value, dict):
        return {k: ("[withheld]" if k in NAME_KEYS else scrub_names(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_names(v) for v in value]
    return value


# --------------------------------------------------------------------------- investigations (plan C015)

INVESTIGATION_STATUS = ("open", "closed")


class VersionConflict(Exception):
    def __init__(self, latest: int):
        super().__init__("version conflict")
        self.latest = latest


def _clean(text: str, lo: int, hi: int, what: str) -> str:
    text = _CTRL.sub("", text or "").strip()
    if not lo <= len(text) <= hi:
        raise ValueError(f"{what} must be {lo} to {hi} characters")
    return text


def create_investigation(conn: sqlite3.Connection, ws: str, *, title: str, detection_ids: list[str] | None,
                         actor: str) -> dict:
    title = _clean(title, 3, 120, "title")
    inv_id = str(uuid.uuid4())
    at = now_iso()
    with Tx(conn):
        conn.execute("INSERT INTO investigations(id, workspace_id, title, status, version, created_by, created_at,"
                     " updated_at) VALUES (?,?,?,?,?,?,?,?)", (inv_id, ws, title, "open", 1, actor, at, at))
        audit(conn, ws, actor, "investigation.create", inv_id)
    for det_id in detection_ids or []:
        add_to_investigation(conn, ws, inv_id, det_id, actor=actor)
    return get_investigation(conn, ws, inv_id)


def _inv_row(conn: sqlite3.Connection, ws: str, inv_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM investigations WHERE workspace_id = ? AND id = ?", (ws, inv_id)).fetchone()
    if row is None:
        raise NotFound(inv_id)
    return row


def add_to_investigation(conn: sqlite3.Connection, ws: str, inv_id: str, det_id: str, *, actor: str) -> dict:
    _inv_row(conn, ws, inv_id)
    if conn.execute("SELECT 1 FROM detections WHERE workspace_id = ? AND id = ?", (ws, det_id)).fetchone() is None:
        raise NotFound(det_id)
    with Tx(conn):
        cur = conn.execute("INSERT OR IGNORE INTO investigation_items(investigation_id, detection_id, added_by,"
                           " added_at) VALUES (?,?,?,?)", (inv_id, det_id, actor, now_iso()))
        if cur.rowcount:
            conn.execute("UPDATE investigations SET version = version + 1, updated_at = ? WHERE id = ?",
                         (now_iso(), inv_id))
            audit(conn, ws, actor, "investigation.add", f"{inv_id}:{det_id}")
    return get_investigation(conn, ws, inv_id)


def add_note(conn: sqlite3.Connection, ws: str, inv_id: str, *, body: str, actor: str) -> dict:
    _inv_row(conn, ws, inv_id)
    body = _clean(body, 1, 2000, "note")
    with Tx(conn):
        conn.execute("INSERT INTO investigation_notes(investigation_id, author, body, at) VALUES (?,?,?,?)",
                     (inv_id, actor, body, now_iso()))
        conn.execute("UPDATE investigations SET version = version + 1, updated_at = ? WHERE id = ?",
                     (now_iso(), inv_id))
        audit(conn, ws, actor, "investigation.note", inv_id)
    return get_investigation(conn, ws, inv_id)


def set_investigation_status(conn: sqlite3.Connection, ws: str, inv_id: str, *, status: str, expected_version: int,
                             actor: str) -> dict:
    if status not in INVESTIGATION_STATUS:
        raise ValueError("status must be open or closed")
    with Tx(conn):
        row = _inv_row(conn, ws, inv_id)
        if row["version"] != expected_version:
            raise VersionConflict(row["version"])
        conn.execute("UPDATE investigations SET status = ?, version = version + 1, updated_at = ? WHERE id = ?",
                     (status, now_iso(), inv_id))
        audit(conn, ws, actor, f"investigation.{status}", inv_id)
    return get_investigation(conn, ws, inv_id)


def list_investigations(conn: sqlite3.Connection, ws: str) -> list[dict]:
    rows = conn.execute(
        """SELECT i.*, (SELECT COUNT(*) FROM investigation_items t WHERE t.investigation_id = i.id) items,
             (SELECT COUNT(*) FROM investigation_notes n WHERE n.investigation_id = i.id) notes
           FROM investigations i WHERE workspace_id = ? ORDER BY created_at DESC, id""", (ws,)).fetchall()
    return [{"id": r["id"], "title": r["title"], "status": r["status"], "version": r["version"],
             "created_by": r["created_by"], "created_at": r["created_at"], "updated_at": r["updated_at"],
             "detections": r["items"], "notes": r["notes"]} for r in rows]


def get_investigation(conn: sqlite3.Connection, ws: str, inv_id: str) -> dict:
    row = _inv_row(conn, ws, inv_id)
    ids = [r["detection_id"] for r in conn.execute(
        "SELECT detection_id FROM investigation_items WHERE investigation_id = ? ORDER BY added_at, detection_id",
        (inv_id,))]
    dets = []
    for det_id in ids:
        r = conn.execute("SELECT * FROM detections WHERE workspace_id = ? AND id = ?", (ws, det_id)).fetchone()
        if r is not None:
            dets.append(_det_dict(r))
    notes = [dict(n) for n in conn.execute(
        "SELECT seq, author, body, at FROM investigation_notes WHERE investigation_id = ? ORDER BY seq", (inv_id,))]
    timeline = sorted(
        [{"at": d["first_seen"], "kind": "detection", "text": d["title"], "ref": d["id"]} for d in dets]
        + [{"at": n["at"], "kind": "note", "text": n["body"], "ref": str(n["seq"])} for n in notes],
        key=lambda t: t["at"])
    return {"id": row["id"], "title": row["title"], "status": row["status"], "version": row["version"],
            "created_by": row["created_by"], "created_at": row["created_at"], "updated_at": row["updated_at"],
            "detections": dets, "notes": notes, "timeline": timeline,
            "assets": sorted({ip for d in dets for ip in (d["src_ip"], d["dst_ip"]) if ip})}


# --------------------------------------------------------------------------- evidence graph and asset detail

def evidence_graph(conn: sqlite3.Connection, ws: str, det_id: str) -> dict:
    """Nodes for the detection, its addresses and its evidence events; edges labelled by link method."""
    det = detection_detail(conn, ws, det_id)
    nodes = [{"id": det["id"], "type": "detection", "label": det["title"], "kind": det["kind"]}]
    edges = []
    seen = {det["id"]}
    for ip in (det["src_ip"], det["dst_ip"]):
        if ip and ip not in seen:
            seen.add(ip)
            nodes.append({"id": ip, "type": "address", "label": ip, "zone": analysis.zone(ip)})
            edges.append({"from": det["id"], "to": ip, "label": "source" if ip == det["src_ip"] else "destination"})
    for e in det["evidence"][:60]:
        ev = e["event"]
        if ev["event_id"] in seen:
            continue
        seen.add(ev["event_id"])
        nodes.append({"id": ev["event_id"], "type": "event", "label": f"{ev['source_kind']} {ev['observed_at'][11:19]}",
                      "role": e["role"], "confidence": e["confidence"]})
        edges.append({"from": det["id"], "to": ev["event_id"], "label": f"{e['method']} ({e['confidence']})"})
        for ip in (ev["src_ip"], ev["dst_ip"]):
            if ip and ip not in seen:
                seen.add(ip)
                nodes.append({"id": ip, "type": "address", "label": ip, "zone": analysis.zone(ip)})
            if ip:
                edges.append({"from": ev["event_id"], "to": ip, "label": "src" if ip == ev["src_ip"] else "dst"})
    return {"detection_id": det_id, "nodes": nodes, "edges": edges, "truncated": len(det["evidence"]) > 60}


def asset_detail(conn: sqlite3.Connection, ws: str, address: str) -> dict:
    import ipaddress as _ip
    try:
        address = str(_ip.ip_address(address))
    except ValueError:
        raise ValueError("address must be an IPv4 or IPv6 address") from None
    rng = analysis.data_range(conn, ws)
    match = [a for a in (analysis.assets(conn, ws, *rng) if rng else []) if a["address"] == address]
    if not match:
        raise NotFound(address)
    from . import features
    wins = features.load_windows(conn, ws, asset=address)
    dets = [d for d in list_detections(conn, ws) if address in (d["src_ip"], d["dst_ip"])]
    top = conn.execute(
        """SELECT dst_ip, COUNT(*) n FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn' AND src_ip = ?
           GROUP BY dst_ip ORDER BY n DESC LIMIT 8""", (ws, address)).fetchall()
    return {**match[0], "detections": dets, "top_peers": [{"address": r["dst_ip"], "connections": r["n"]} for r in top],
            "activity": [{"bucket_start": w["bucket_start"], "conns": w["features"]["conns"],
                          "coverage": w["coverage"]} for w in wins][-720:]}
