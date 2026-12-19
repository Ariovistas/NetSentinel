"""Evidence-linked detections (plan C012 / C013 / C014).

Detector families, each with an explicit policy version (see also :mod:`rarity` and :mod:`models`):

* ``signature``: Suricata alerts grouped by (signature, source, destination, 5-minute interval).
  Every group links back to its alert records, to the EVE flow with the same flow_id from the same
  sensor, and to Zeek connections that share the Community ID within +/- 300 s. One candidate is a
  ``unique_candidate``; more than one are all kept as ``ambiguous_candidate``. Co-occurrence is
  evidence to review, never proof of compromise.
* ``baseline_anomaly``: per lab-zone source address, robust median/MAD deviation of per-minute
  connection count, unique destination ports and unique peers. Only windows with ``ok`` coverage
  are eligible; scoring pauses on degraded or unknown coverage instead of treating gaps as normal.
  A robust z-score is a rank, not a probability of intrusion.

* ``beacon_periodicity``, ``dns_tunnel``, ``nxdomain_burst``, ``tls_legacy``, ``upload_volume``:
  behavioural families in :mod:`rarity`.
* ``ml_anomaly``: windows scored by the promoted Isolation Forest model in :mod:`models`.

Detections are upserted by a stable group key, so re-running is idempotent. When late evidence
changes a group, its revision goes up and the previous facts stay in ``detection_history``.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import statistics
import uuid
from collections import defaultdict

from . import analysis, models, rarity
from .schema import canonical_json, iso_us
from .store import Tx
from .workspace import NAMESPACE, now_iso

CORRELATION_POLICY = "corr-v1: group 5 min; community id +/-300 s; eve flow_id same sensor"
BASELINE_POLICY = "robust-mad-v1: z>=6 and +10 over median; >=10 ok windows; ok coverage only"
GROUP_US = 300_000_000
CID_TOLERANCE_US = 300_000_000
SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "info"}
MIN_ELIGIBLE = 10
Z_THRESHOLD = 6.0
MIN_EXCESS = 10
FEATURE_LABELS = {"conns": "connection count", "unique_dst_ports": "number of destination ports",
                  "unique_peers": "number of peers"}


def _signature_candidates(conn: sqlite3.Connection, ws: str) -> list[dict]:
    alerts = conn.execute(
        """SELECT * FROM events WHERE workspace_id = ? AND source_kind = 'suricata.eve'
           AND record_type = 'alert' ORDER BY observed_us, event_id""", (ws,)).fetchall()
    groups: dict[str, dict] = {}
    for a in alerts:
        d = json.loads(a["details"])
        bucket = a["observed_us"] - a["observed_us"] % GROUP_US
        key = f"sig|{d['signature_id']}|{a['src_ip']}|{bucket}"
        g = groups.setdefault(key, {
            "group_key": key, "kind": "signature", "policy": CORRELATION_POLICY,
            "title": d.get("signature") or f"signature {d['signature_id']}",
            "severity": SEVERITY.get(d.get("severity"), "unrated"),
            "src_ip": a["src_ip"], "dst_ip": a["dst_ip"], "first_us": a["observed_us"],
            "last_us": a["observed_us"], "links": {}, "alerts": [],
            "facts": {"signature_id": d["signature_id"], "rev": d.get("rev"), "category": d.get("category"),
                      "source_severity": d.get("severity"), "observed_actions": set(), "destinations": set(),
                      "interval_start": iso_us(bucket)}})
        g["first_us"] = min(g["first_us"], a["observed_us"])
        g["last_us"] = max(g["last_us"], a["observed_us"])
        g["alerts"].append(a)
        if a["dst_ip"]:
            g["facts"]["destinations"].add(a["dst_ip"])
        if d.get("observed_action"):
            g["facts"]["observed_actions"].add(d["observed_action"])
        g["links"][(a["event_id"], "alert")] = ("source_record", "rule_match")

        if a["source_flow_id"]:
            for f in conn.execute(
                """SELECT event_id FROM events WHERE workspace_id = ? AND sensor_id = ? AND source_epoch = ?
                   AND source_kind = 'suricata.eve' AND record_type = 'flow' AND source_flow_id = ?""",
                (ws, a["sensor_id"], a["source_epoch"], a["source_flow_id"])):
                g["links"][(f["event_id"], "flow")] = ("eve_flow_id", "same_sensor")
        if a["community_id"]:
            cands = conn.execute(
                """SELECT event_id FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn'
                   AND community_id = ? AND observed_us BETWEEN ? AND ? ORDER BY observed_us, event_id""",
                (ws, a["community_id"], a["observed_us"] - CID_TOLERANCE_US,
                 a["observed_us"] + CID_TOLERANCE_US)).fetchall()
            confidence = "unique_candidate" if len(cands) == 1 else "ambiguous_candidate"
            for c in cands:
                g["links"][(c["event_id"], "connection")] = ("community_id_v1", confidence)

    out = []
    for g in groups.values():
        g["facts"]["observed_actions"] = sorted(g["facts"]["observed_actions"])
        dests = sorted(g["facts"]["destinations"])
        g["facts"]["destinations"] = dests
        g["dst_ip"] = dests[0] if len(dests) == 1 else None
        g["facts"]["alert_count"] = len(g.pop("alerts"))
        conns = [v[1] for (eid, role), v in g["links"].items() if role == "connection"]
        unique = conns.count("unique_candidate")
        ambiguous = conns.count("ambiguous_candidate")
        g["facts"]["connection_candidates"] = {"unique": unique, "ambiguous": ambiguous}
        if not conns:
            summary = "no matching connection found"
        elif not ambiguous:
            summary = f"{unique} alert(s) each matched exactly one connection (candidate, not proof)"
        else:
            summary = (f"{ambiguous} possible connections share the same flow key, so the link is ambiguous"
                       + (f"; {unique} other match(es) are unique" if unique else ""))
        g["facts"]["link_summary"] = summary
        out.append(g)
    return out


def _anomaly_candidates(conn: sqlite3.Connection, ws: str) -> list[dict]:
    rng = analysis.data_range(conn, ws)
    if rng is None:
        return []
    lo, hi = rng
    cov = analysis.coverage_map(conn, ws, lo, hi)
    revisions = {r["b"]: r["rev"] for r in conn.execute(
        "SELECT bucket_start_us b, MAX(revision) rev FROM window_dirty WHERE workspace_id = ? GROUP BY b", (ws,))}
    per_asset: dict[str, dict[int, dict]] = defaultdict(dict)
    for r in conn.execute(
        """SELECT src_ip, observed_us - (observed_us % ?) b, COUNT(*) conns,
             COUNT(DISTINCT dst_port) ports, COUNT(DISTINCT dst_ip) peers
           FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn' GROUP BY src_ip, b""",
        (analysis.BUCKET_US, ws)):
        if analysis.zone(r["src_ip"]) == "lab":
            per_asset[r["src_ip"]][r["b"]] = {"conns": r["conns"], "unique_dst_ports": r["ports"],
                                              "unique_peers": r["peers"]}
    out = []
    zero = {"conns": 0, "unique_dst_ports": 0, "unique_peers": 0}
    for ip, seen in sorted(per_asset.items()):
        span = range(min(seen), max(seen) + analysis.BUCKET_US, analysis.BUCKET_US)
        eligible = {b: seen.get(b, zero) for b in span if cov.get(b, {}).get("coverage") == "ok"}
        if len(eligible) < MIN_ELIGIBLE:
            continue
        paused = sum(1 for b in span if cov.get(b, {}).get("coverage") != "ok")
        base = {}
        for feat in zero:
            values = [w[feat] for w in eligible.values()]
            med = statistics.median(values)
            mad = statistics.median([abs(v - med) for v in values])
            base[feat] = (med, max(1.4826 * mad, 1.0))
        for b, w in sorted(eligible.items()):
            scores = {f: (w[f] - base[f][0]) / base[f][1] for f in zero}
            hits = [f for f in zero if scores[f] >= Z_THRESHOLD and w[f] >= base[f][0] + MIN_EXCESS]
            if not hits:
                continue
            top = max(hits, key=lambda f: scores[f])
            out.append({
                "group_key": f"anom|{ip}|{b}|robust-mad-v1", "kind": "baseline_anomaly",
                "policy": BASELINE_POLICY,
                "title": f"Unusual {FEATURE_LABELS[top]} from {ip} for one minute",
                "severity": "unrated", "src_ip": ip, "dst_ip": None, "first_us": b,
                "last_us": b + analysis.BUCKET_US - 1,
                "facts": {
                    "window_start": iso_us(b), "window_revision": revisions.get(b, 0),
                    "features": {f: {"value": w[f], "baseline_median": base[f][0],
                                     "robust_scale": round(base[f][1], 3), "robust_z": round(scores[f], 2)}
                                 for f in zero},
                    "triggered_by": hits, "eligible_windows": len(eligible),
                    "windows_paused_for_coverage": paused,
                    "note": "Robust z is a rank against this address's own baseline, not a probability of intrusion.",
                },
                "links": {}, "window_bucket": b,
            })
    for cand in out:
        b = cand.pop("window_bucket")
        for r in conn.execute(
            """SELECT event_id FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn' AND src_ip = ?
               AND observed_us >= ? AND observed_us < ? ORDER BY observed_us, event_id LIMIT 50""",
            (ws, cand["src_ip"], b, b + analysis.BUCKET_US)):
            cand["links"][(r["event_id"], "connection")] = ("window_member", "in_window")
    return out


def _ml_links(conn: sqlite3.Connection, ws: str, cand: dict) -> None:
    for asset, b in cand.pop("windows", [])[:10]:
        for r in conn.execute(
            """SELECT event_id FROM events WHERE workspace_id = ? AND source_kind = 'zeek.conn' AND src_ip = ?
               AND observed_us >= ? AND observed_us < ? ORDER BY observed_us, event_id LIMIT 20""",
            (ws, asset, b, b + analysis.BUCKET_US)):
            cand["links"][(r["event_id"], "connection")] = ("window_member", "in_window")


def detector_status(conn: sqlite3.Connection, ws: str) -> dict:
    row = conn.execute("SELECT detector_status FROM worker_state WHERE workspace_id = ?", (ws,)).fetchone()
    return json.loads(row["detector_status"]) if row and row["detector_status"] else {}


def refresh(conn: sqlite3.Connection, ws: str) -> dict:
    """Recompute detections for a workspace and upsert them. Safe to call any number of times."""
    behavioural, status = rarity.candidates(conn, ws)
    ml, status["ml_anomaly"] = models.score_windows(conn, ws)
    for cand in ml:
        _ml_links(conn, ws, cand)
    status["signature"] = {"status": "scored"}
    status["baseline_anomaly"] = {"status": "scored"}
    candidates = _signature_candidates(conn, ws) + _anomaly_candidates(conn, ws) + behavioural + ml
    created = updated = 0
    at = now_iso()
    with Tx(conn):
        for c in candidates:
            links = sorted((eid, role, m, conf) for (eid, role), (m, conf) in c["links"].items())
            facts_json = canonical_json(c["facts"])
            digest = "sha256:" + hashlib.sha256(canonical_json([links, c["facts"]]).encode()).hexdigest()
            det_id = str(uuid.uuid5(NAMESPACE, f"{ws}|{c['group_key']}"))
            row = conn.execute("SELECT revision, evidence_digest, facts FROM detections WHERE id = ?",
                               (det_id,)).fetchone()
            if row is not None and row["evidence_digest"] == digest:
                continue
            if row is None:
                revision = 1
                conn.execute(
                    """INSERT INTO detections(id, workspace_id, group_key, kind, policy_version, title, severity,
                       src_ip, dst_ip, first_us, last_us, facts, evidence_digest, revision, status,
                       review_version, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (det_id, ws, c["group_key"], c["kind"], c["policy"], c["title"], c["severity"],
                     c["src_ip"], c["dst_ip"], c["first_us"], c["last_us"], facts_json, digest, revision,
                     "open", 0, at))
                created += 1
            else:
                old_links = [dict(r) for r in conn.execute(
                    "SELECT event_id, role, method, confidence FROM evidence_links WHERE detection_id = ?"
                    " ORDER BY event_id, role", (det_id,))]
                snapshot = canonical_json({"facts": json.loads(row["facts"]), "links": old_links})
                conn.execute(
                    "INSERT INTO detection_history(detection_id, revision, evidence_digest, facts, recorded_at)"
                    " VALUES (?,?,?,?,?)", (det_id, row["revision"], row["evidence_digest"], snapshot, at))
                revision = row["revision"] + 1
                conn.execute(
                    """UPDATE detections SET facts = ?, evidence_digest = ?, revision = ?, first_us = ?,
                       last_us = ? WHERE id = ?""",
                    (facts_json, digest, revision, c["first_us"], c["last_us"], det_id))
                conn.execute("DELETE FROM evidence_links WHERE detection_id = ?", (det_id,))
                updated += 1
            conn.executemany(
                "INSERT INTO evidence_links(detection_id, event_id, role, method, confidence) VALUES (?,?,?,?,?)",
                [(det_id, eid, role, m, conf) for eid, role, m, conf in links])
        conn.execute(
            """INSERT INTO worker_state(workspace_id, detector_status) VALUES (?, ?)
               ON CONFLICT(workspace_id) DO UPDATE SET detector_status = excluded.detector_status""",
            (ws, json.dumps(status, sort_keys=True)))
    return {"candidates": len(candidates), "created": created, "updated": updated}
