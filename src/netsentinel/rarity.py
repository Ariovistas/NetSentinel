"""Behavioural detector families over Zeek records (plan C012 / C014).

Each family has an explicit policy version and produces evidence-linked candidates in the same shape
as :mod:`detect`. None of them is a verdict: periodicity, long random DNS labels, NXDOMAIN bursts,
legacy TLS and upload volume all have benign explanations, which is why every detection goes to review.

* ``beacon_periodicity``: a lab host contacts the same rare destination on a regular schedule.
  "Rare" means at most two lab hosts ever talk to that destination, so shared services such as NTP
  or update mirrors do not qualify however regular they are.
* ``dns_tunnel``: many long, high-entropy first labels under one parent domain from one host.
* ``nxdomain_burst``: many distinct names answered NXDOMAIN in a short interval (DGA-like).
* ``tls_legacy``: SSLv3 / TLS 1.0 / TLS 1.1 sessions to a server only one or two lab hosts use.
* ``upload_volume``: a lab host sends far more than it receives to one external address.

Names are needed for the two DNS families. When the workspace withholds DNS names the families report
``not_scored`` with that reason rather than pretending the host is clean.
"""

from __future__ import annotations

import math
import sqlite3
import statistics
from collections import Counter, defaultdict

from . import analysis
from .schema import iso_us

BEACON_POLICY = "beacon-periodicity-v1: >=8 conns, 15 s..1 h median gap, >=80% gaps within 20%, dst used by <=2 lab hosts"
DNS_TUNNEL_POLICY = "dns-tunnel-v1: >=20 queries/10 min under one parent, first label >=30 chars, entropy >=3.5 bits"
NX_POLICY = "nxdomain-burst-v1: >=15 distinct NXDOMAIN names from one host in 5 min"
TLS_POLICY = "tls-legacy-v1: SSLv3/TLSv10/TLSv11 to a server used by <=2 lab hosts"
UPLOAD_POLICY = "upload-volume-v1: >=100 MB known orig bytes to one external address in 10 min, ratio >=20"

LEGACY_TLS = {"SSLv3", "TLSv10", "TLSv11"}
MAX_LINKS = 60


def shannon(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _coverage_summary(cov: dict[int, dict], lo: int, hi: int) -> dict[str, int]:
    out: Counter[str] = Counter()
    for b in range(lo - lo % analysis.BUCKET_US, hi, analysis.BUCKET_US):
        out[cov.get(b, {}).get("coverage", "no_data")] += 1
    return dict(sorted(out.items()))


def _links(rows, method: str, confidence: str, role: str = "connection") -> dict:
    return {(r["event_id"], role): (method, confidence) for r in rows[:MAX_LINKS]}


def beacon(conn: sqlite3.Connection, ws: str, cov: dict) -> list[dict]:
    series: dict[tuple, list] = defaultdict(list)
    users: dict[str, set] = defaultdict(set)
    for r in conn.execute(
        """SELECT event_id, observed_us, src_ip, dst_ip, dst_port, transport FROM events
           WHERE workspace_id = ? AND source_kind = 'zeek.conn' AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
           ORDER BY observed_us, event_id""", (ws,)):
        if analysis.zone(r["src_ip"]) != "lab":
            continue
        users[r["dst_ip"]].add(r["src_ip"])
        series[(r["src_ip"], r["dst_ip"], r["dst_port"], r["transport"])].append(r)
    out = []
    for (src, dst, port, proto), rows in sorted(series.items(), key=lambda kv: str(kv[0])):
        if len(rows) < 8 or len(users[dst]) > 2:
            continue
        gaps = [(b["observed_us"] - a["observed_us"]) / 1e6 for a, b in zip(rows, rows[1:], strict=False)]
        med = statistics.median(gaps)
        if not 15 <= med <= 3600:
            continue
        regular = sum(1 for g in gaps if abs(g - med) <= 0.2 * med) / len(gaps)
        if regular < 0.8:
            continue
        lo, hi = rows[0]["observed_us"], rows[-1]["observed_us"]
        jitter = statistics.pstdev(gaps) / med if med else 0.0
        out.append({
            "group_key": f"beacon|{src}|{dst}|{port}|{proto}", "kind": "beacon_periodicity",
            "policy": BEACON_POLICY, "severity": "unrated", "src_ip": src, "dst_ip": dst,
            "title": f"Regular check-ins from {src} to {dst}:{port} every ~{round(med)} s",
            "first_us": lo, "last_us": hi,
            "facts": {"connections": len(rows), "median_interval_s": round(med, 2),
                      "regular_fraction": round(regular, 3), "jitter_ratio": round(jitter, 3),
                      "lab_hosts_using_destination": len(users[dst]), "dst_port": port, "transport": proto,
                      "span_minutes": round((hi - lo) / 6e7, 1), "coverage": _coverage_summary(cov, lo, hi + 1),
                      "note": "Regular timing to a rarely used destination. Telemetry, sync clients and "
                              "health checks look like this too."},
            "links": _links(rows, "periodic_series", "in_series"),
        })
    return out


def _parent(name: str) -> str:
    parts = name.rstrip(".").split(".")
    return ".".join(parts[1:]) if len(parts) > 2 else name


def dns_tunnel(conn: sqlite3.Connection, ws: str, cov: dict, retain_names: bool) -> tuple[list[dict], dict]:
    if not retain_names:
        return [], {"status": "not_scored", "reason": "DNS names are withheld by this workspace's privacy policy"}
    groups: dict[tuple, list] = defaultdict(list)
    for r in conn.execute(
        """SELECT event_id, observed_us, src_ip, json_extract(details, '$.query') q,
             json_extract(details, '$.qtype') qtype FROM events WHERE workspace_id = ?
           AND source_kind = 'zeek.dns' AND src_ip IS NOT NULL AND q IS NOT NULL ORDER BY observed_us, event_id""",
        (ws,)):
        label = r["q"].split(".")[0]
        if len(label) >= 30 and shannon(label) >= 3.5:
            b = r["observed_us"] - r["observed_us"] % 600_000_000
            groups[(r["src_ip"], _parent(r["q"]), b)].append(r)
    out = []
    for (src, parent, b), rows in sorted(groups.items()):
        if len(rows) < 20:
            continue
        names = {r["q"] for r in rows}
        labels = [r["q"].split(".")[0] for r in rows]
        lo, hi = rows[0]["observed_us"], rows[-1]["observed_us"]
        out.append({
            "group_key": f"dnstun|{src}|{parent}|{b}", "kind": "dns_tunnel", "policy": DNS_TUNNEL_POLICY,
            "severity": "unrated", "src_ip": src, "dst_ip": None,
            "title": f"Long random DNS names from {src} under one parent domain",
            "first_us": lo, "last_us": hi,
            "facts": {"queries": len(rows), "unique_names": len(names), "parent_domain": parent,
                      "mean_label_length": round(statistics.mean(len(x) for x in labels), 1),
                      "mean_label_entropy_bits": round(statistics.mean(shannon(x) for x in labels), 2),
                      "qtypes": dict(Counter(r["qtype"] or "unknown" for r in rows)),
                      "interval_start": iso_us(b), "coverage": _coverage_summary(cov, lo, hi + 1),
                      "note": "Encoded data in DNS labels looks like this; so do some CDN and anti-spam lookups."},
            "links": _links(rows, "dns_label_pattern", "in_group", "dns_query"),
        })
    return out, {"status": "scored"}


def nxdomain_burst(conn: sqlite3.Connection, ws: str, cov: dict, retain_names: bool) -> list[dict]:
    groups: dict[tuple, list] = defaultdict(list)
    for r in conn.execute(
        """SELECT event_id, observed_us, src_ip, json_extract(details, '$.query') q FROM events
           WHERE workspace_id = ? AND source_kind = 'zeek.dns' AND json_extract(details, '$.rcode') = 'NXDOMAIN'
           AND src_ip IS NOT NULL ORDER BY observed_us, event_id""", (ws,)):
        b = r["observed_us"] - r["observed_us"] % 300_000_000
        groups[(r["src_ip"], b)].append(r)
    out = []
    for (src, b), rows in sorted(groups.items()):
        distinct = len({r["q"] for r in rows}) if retain_names else None
        if len(rows) < 15 or (distinct is not None and distinct < 15):
            continue
        lo, hi = rows[0]["observed_us"], rows[-1]["observed_us"]
        out.append({
            "group_key": f"nx|{src}|{b}", "kind": "nxdomain_burst", "policy": NX_POLICY, "severity": "unrated",
            "src_ip": src, "dst_ip": None, "title": f"Burst of failed DNS lookups (NXDOMAIN) from {src}",
            "first_us": lo, "last_us": hi,
            "facts": {"nxdomain_answers": len(rows), "distinct_names": distinct, "interval_start": iso_us(b),
                      "coverage": _coverage_summary(cov, lo, hi + 1),
                      "note": "Domain-generation malware does this; so do typos in scripts and stale search domains."
                      + ("" if retain_names else " Names withheld, so distinct count is unknown.")},
            "links": _links(rows, "nxdomain_group", "in_group", "dns_query"),
        })
    return out


def tls_legacy(conn: sqlite3.Connection, ws: str, cov: dict) -> list[dict]:
    users: dict[str, set] = defaultdict(set)
    groups: dict[tuple, list] = defaultdict(list)
    for r in conn.execute(
        """SELECT event_id, observed_us, src_ip, dst_ip, dst_port, json_extract(details, '$.version') v,
             json_extract(details, '$.server_name') sni FROM events WHERE workspace_id = ?
           AND source_kind = 'zeek.ssl' AND src_ip IS NOT NULL ORDER BY observed_us, event_id""", (ws,)):
        if analysis.zone(r["src_ip"]) != "lab":
            continue
        users[r["dst_ip"]].add(r["src_ip"])
        if r["v"] in LEGACY_TLS:
            groups[(r["src_ip"], r["dst_ip"], r["v"])].append(r)
    out = []
    for (src, dst, version), rows in sorted(groups.items()):
        if len(users[dst]) > 2:
            continue
        lo, hi = rows[0]["observed_us"], rows[-1]["observed_us"]
        out.append({
            "group_key": f"tlslegacy|{src}|{dst}|{version}", "kind": "tls_legacy", "policy": TLS_POLICY,
            "severity": "low", "src_ip": src, "dst_ip": dst,
            "title": f"Legacy {version} sessions from {src} to {dst}",
            "first_us": lo, "last_us": hi,
            "facts": {"sessions": len(rows), "tls_version": version, "lab_hosts_using_server": len(users[dst]),
                      "server_names": sorted({r["sni"] for r in rows if r["sni"]})[:5],
                      "coverage": _coverage_summary(cov, lo, hi + 1),
                      "note": "Old embedded devices and printers often still speak legacy TLS. "
                              "Severity is policy (weak protocol), not evidence of an attack."},
            "links": _links(rows, "tls_version_policy", "direct", "tls_session"),
        })
    return out


def upload_volume(conn: sqlite3.Connection, ws: str, cov: dict) -> list[dict]:
    groups: dict[tuple, list] = defaultdict(list)
    for r in conn.execute(
        """SELECT event_id, observed_us, src_ip, dst_ip, json_extract(details, '$.orig_bytes') ob,
             json_extract(details, '$.resp_bytes') rb FROM events WHERE workspace_id = ?
           AND source_kind = 'zeek.conn' AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
           ORDER BY observed_us, event_id""", (ws,)):
        if analysis.zone(r["src_ip"]) != "lab" or analysis.zone(r["dst_ip"]) != "external":
            continue
        b = r["observed_us"] - r["observed_us"] % 600_000_000
        groups[(r["src_ip"], r["dst_ip"], b)].append(r)
    out = []
    for (src, dst, b), rows in sorted(groups.items()):
        known = [r for r in rows if r["ob"] is not None and r["rb"] is not None]
        sent = sum(r["ob"] for r in known)
        recv = sum(r["rb"] for r in known)
        if sent < 100 * 2**20 or sent < 20 * max(recv, 1):
            continue
        lo, hi = rows[0]["observed_us"], rows[-1]["observed_us"]
        out.append({
            "group_key": f"upload|{src}|{dst}|{b}", "kind": "upload_volume", "policy": UPLOAD_POLICY,
            "severity": "unrated", "src_ip": src, "dst_ip": dst,
            "title": f"Large upload from {src} to {dst} ({sent / 2**20:.0f} MiB out)",
            "first_us": lo, "last_us": hi,
            "facts": {"known_orig_bytes": sent, "known_resp_bytes": recv,
                      "ratio": round(sent / max(recv, 1), 1), "connections": len(rows),
                      "connections_bytes_unknown": len(rows) - len(known), "interval_start": iso_us(b),
                      "coverage": _coverage_summary(cov, lo, hi + 1),
                      "note": "Exfiltration looks like this. So do backups, photo sync and video calls."},
            "links": _links(rows, "volume_group", "in_group"),
        })
    return out


def candidates(conn: sqlite3.Connection, ws: str) -> tuple[list[dict], dict]:
    rng = analysis.data_range(conn, ws)
    if rng is None:
        return [], {}
    cov = analysis.coverage_map(conn, ws, *rng)
    retain = bool(conn.execute("SELECT retain_names FROM workspaces WHERE id = ?", (ws,)).fetchone()[0])
    status = {}
    found = beacon(conn, ws, cov)
    status["beacon_periodicity"] = {"status": "scored"}
    tun, status["dns_tunnel"] = dns_tunnel(conn, ws, cov, retain)
    found += tun
    found += nxdomain_burst(conn, ws, cov, retain)
    status["nxdomain_burst"] = {"status": "scored", **({} if retain else {"note": "distinct names unknown"})}
    found += tls_legacy(conn, ws, cov)
    status["tls_legacy"] = {"status": "scored"}
    found += upload_volume(conn, ws, cov)
    status["upload_volume"] = {"status": "scored"}
    return found, status
