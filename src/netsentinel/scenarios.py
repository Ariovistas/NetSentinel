"""Seeded synthetic scenarios with ground-truth labels (plan T-series test data, demo and evaluation).

Everything is invented: documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
``*.example.test`` names and fixed timestamps. Nothing is captured from a real network.

The "office" scenario is a small office (default 16 hosts, 4 hours) with six labelled incidents and three
benign look-alikes that a good detector should leave alone:

====================  ============  =========================================================
label                 host          story
====================  ============  =========================================================
beacon                .41 camera    TLS to 203.0.113.77 every 60 s (+/-1.5 s) for most of the run
port_scan             .23 desktop   REJ sweep of 10 hosts x 12 ports, plus a Suricata test alert
dns_tunnel            .27 laptop    40 long, high-entropy subdomain queries under one parent
dga_nxdomain          .35 laptop    30 distinct random names, all NXDOMAIN, in 3 minutes
exfil_upload          .29 desktop   ~150 MB uploaded to 198.51.100.200 in 8 minutes
legacy_tls            .38 printer   TLSv1.0 sessions to 203.0.113.90
benign: backup        .50 server    ~200 MB to the internal NAS 192.0.2.60 (internal, so not exfil)
benign: update wave   all hosts     every host fetches updates from the same CDN at once
benign: ntp           all hosts     NTP to the gateway every 64 s (periodic but shared by many)
====================  ============  =========================================================

Coverage stories: packet loss (degraded) for 4 minutes and a 3-minute sensor outage (no data).
"""

from __future__ import annotations

import base64
import json
import random
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

GATEWAY = "192.0.2.1"
NAS = "192.0.2.60"
CDN = "198.51.100.10"
WEB = ["198.51.100.20", "198.51.100.21", "198.51.100.35", "198.51.100.48", "203.0.113.10", "203.0.113.25",
       "203.0.113.40", "198.51.100.61"]
NAMES = ["news.example.test", "mail.example.test", "video.example.test", "docs.example.test", "maps.example.test",
         "chat.example.test", "wiki.example.test", "crm.example.test"]
BEACON_DST = "203.0.113.77"
EXFIL_DST = "198.51.100.200"
LEGACY_DST = "203.0.113.90"
SCAN_PORTS = [21, 22, 23, 80, 135, 139, 443, 445, 3389, 5900, 8080, 8443]


@dataclass
class Incident:
    label: str
    src_ip: str
    start: str
    end: str
    expected_kinds: list[str]
    malicious: bool = True
    dst_ip: str | None = None
    note: str = ""


@dataclass
class Scenario:
    name: str
    seed: int
    start: str
    minutes: int
    hosts: list[str]
    incidents: list[Incident] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    counts: dict = field(default_factory=dict)

    def labels(self) -> dict:
        return {"schema": "ns.labels.v1", "scenario": self.name, "seed": self.seed, "start": self.start,
                "minutes": self.minutes, "hosts": self.hosts, "coverage": self.coverage,
                "incidents": [asdict(i) for i in self.incidents], "counts": self.counts}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _iso_min(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def office(*, hours: float = 4.0, hosts: int = 16, seed: int = 27,
           start: datetime = datetime(2026, 3, 10, 8, 0, tzinfo=UTC)) -> tuple[Scenario, dict[str, list]]:
    """Build the office scenario in memory. Returns (scenario with labels, {filename: rows})."""
    if not 1.0 <= hours <= 24.0:
        raise ValueError("hours must be between 1 and 24")
    if not 12 <= hosts <= 60:
        raise ValueError("hosts must be between 12 and 60")
    rnd = random.Random(seed)
    base = start.timestamp()
    minutes = int(hours * 60)
    lab = [f"192.0.2.{20 + i}" for i in range(hosts)]
    for special in ("192.0.2.41", "192.0.2.38", "192.0.2.35", "192.0.2.50"):
        if special not in lab:
            lab.append(special)
    workers = [h for h in lab if h not in ("192.0.2.41", "192.0.2.38", "192.0.2.50")]
    conn, dns, ssl, eve, loss = [], [], [], [], []
    uid_n = [0]
    flow_n = [900000]

    def at(m: float) -> float:
        return base + m * 60

    def uid() -> str:
        uid_n[0] += 1
        return f"CO{uid_n[0]:06d}"

    def add_conn(ts, src, dst, dport, proto="tcp", service=None, ob=None, rb=None, state="SF", dur=None,
                 sport=None):
        sport = sport or rnd.randint(40000, 60999)
        rec = {"ts": round(ts, 6), "uid": uid(), "id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst,
               "id.resp_p": dport, "proto": proto, "conn_state": state}
        if service:
            rec["service"] = service
        if dur is not None:
            rec["duration"] = dur
        if ob is not None:
            rec.update(orig_bytes=ob, resp_bytes=rb, orig_pkts=max(1, ob // 1200), resp_pkts=max(1, rb // 1200))
        conn.append(rec)
        return rec

    def lookup(ts, src, name, rcode="NOERROR", answer=True):
        rec = add_conn(ts, src, GATEWAY, 53, "udp", "dns", 48, 120 if answer else 48, dur=0.01)
        row = {"ts": _iso(ts), "uid": rec["uid"], "id.orig_h": src, "id.orig_p": rec["id.orig_p"],
               "id.resp_h": GATEWAY, "id.resp_p": 53, "proto": "udp", "query": name, "qtype_name": "A",
               "rcode_name": rcode, "rtt": 0.011}
        if answer and rcode == "NOERROR":
            row["answers"] = [rnd.choice(WEB)]
        dns.append(row)

    def tls(ts, src, dst, name, ob, rb, version="TLSv13", port=443):
        rec = add_conn(ts, src, dst, port, "tcp", "ssl", ob, rb, dur=round(rnd.uniform(0.2, 6.0), 3))
        ssl.append({"ts": _iso(ts + 0.04), "uid": rec["uid"], "id.orig_h": src, "id.orig_p": rec["id.orig_p"],
                    "id.resp_h": dst, "id.resp_p": port, "version": version, "server_name": name,
                    "established": True})
        return rec

    def alert(ts, src, dst, dport, sid, sig, severity, category):
        flow_n[0] += 1
        eve.append({"timestamp": _iso(ts).replace("Z", "+0000"), "flow_id": flow_n[0], "event_type": "alert",
                    "src_ip": src, "src_port": rnd.randint(40000, 60999), "dest_ip": dst, "dest_port": dport,
                    "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1,
                                              "signature": sig, "category": category, "severity": severity}})

    # --------------------------------------------------------------- incident timing (minutes from start)
    scan_m = int(minutes * 0.32)
    tunnel_m = int(minutes * 0.52)
    dga_m = int(minutes * 0.68)
    exfil_m = int(minutes * 0.80)
    backup_m = int(minutes * 0.14)
    update_m = int(minutes * 0.25)
    loss_m = int(minutes * 0.42)
    silent_m = int(minutes * 0.60)
    beacon_from = 20
    silent = set(range(silent_m, silent_m + 3))
    lossy = {loss_m + i: p for i, p in enumerate((1.6, 3.4, 2.8, 1.2))}

    for m in range(minutes):
        t0 = at(m)
        if m in silent:
            continue  # sensor outage: no events, no health sample
        loss.append({"ts": _iso_min(t0 + 60), "ts_delta": 60.0, "peer": "zeek-office-1",
                     "gaps": int(lossy.get(m, 0.0) * 10), "acks": 1000, "percent_lost": lossy.get(m, 0.0)})
        hour_frac = (m % 60) / 60
        for h in workers:
            busy = 1.0 + 0.4 * (0.5 - abs(hour_frac - 0.5))
            for _ in range(max(0, int(rnd.gauss(2.2 * busy, 0.9)))):
                ts = t0 + rnd.uniform(0, 59.5)
                name = rnd.choice(NAMES)
                lookup(ts, h, name)
                tls(ts + 0.08, h, rnd.choice(WEB), name, rnd.randint(700, 4200), rnd.randint(3000, 95000))
            if rnd.random() < 0.12:
                add_conn(t0 + rnd.uniform(0, 59), h, NAS, 445, "tcp", "smb", rnd.randint(2000, 9000),
                         rnd.randint(20000, 400000), dur=round(rnd.uniform(1, 20), 2))
        # NTP from every host, every 64 s: periodic but shared, so not a rare-destination beacon
        for i, h in enumerate(lab):
            if (m * 60 + i * 3) % 64 < 60:
                add_conn(t0 + (i * 3) % 60 + rnd.uniform(0, 0.5), h, GATEWAY, 123, "udp", "ntp", 48, 48, dur=0.002)
        # camera beacon
        if m >= beacon_from:
            tls(t0 + 11 + rnd.uniform(-1.5, 1.5), "192.0.2.41", BEACON_DST, "cam-telemetry.example.test",
                380, 1210)
            if m in (beacon_from + 40, beacon_from + 95):
                alert(t0 + 11.2, "192.0.2.41", BEACON_DST, 443, 9100102,
                      "NS-TEST synthetic periodic beacon to rare destination", 3, "Potentially Bad Traffic")
        # printer with legacy TLS every 15 minutes
        if m % 15 == 4:
            tls(t0 + 30, "192.0.2.38", LEGACY_DST, "printer-cloud.example.test", 900, 2400, version="TLSv10")
        # backup server: quiet, except the scheduled backup to the NAS
        if m % 5 == 0:
            add_conn(t0 + 2, "192.0.2.50", NAS, 445, "tcp", "smb", 1500, 6000, dur=0.5)
        if backup_m <= m < backup_m + 6:
            for k in range(3):
                add_conn(t0 + 5 + k * 15, "192.0.2.50", NAS, 445, "tcp", "smb", 11_500_000, 90_000, dur=14.0)
        # update wave: every host, same CDN, same minute
        if update_m <= m < update_m + 2:
            for h in lab:
                ts = t0 + rnd.uniform(0, 50)
                lookup(ts, h, "updates.example.test")
                tls(ts + 0.1, h, CDN, "updates.example.test", 2000, rnd.randint(4_000_000, 9_000_000))
        # port scan from the desktop .23
        if m == scan_m:
            targets = [f"192.0.2.{n}" for n in range(70, 80)]
            for i, (host, port) in enumerate((h, p) for h in targets for p in SCAN_PORTS):
                ts = t0 + 8 + i * 0.12
                open_port = host == "192.0.2.72" and port in (80, 443)
                add_conn(ts, "192.0.2.23", host, port, "tcp", None, 120 if open_port else 0,
                         300 if open_port else 0, state="SF" if open_port else "REJ",
                         dur=0.2 if open_port else 0.001, sport=52000 + i)
            alert(t0 + 9, "192.0.2.23", "192.0.2.74", 445, 9100101, "NS-TEST synthetic internal port sweep", 2,
                  "Attempted Information Leak")
        # DNS tunnel from .27
        if tunnel_m <= m < tunnel_m + 8:
            for k in range(5):
                chunk = base64.b32encode(rnd.randbytes(26)).decode().rstrip("=").lower()
                lookup(t0 + 3 + k * 11, "192.0.2.27", f"{chunk}.t.exfil-lab.test", answer=False)
        # DGA-like NXDOMAIN burst from .35
        if dga_m <= m < dga_m + 3:
            for k in range(10):
                name = "".join(rnd.choice("bcdfghjklmnpqrstvwxz") for _ in range(rnd.randint(10, 16))) + ".test"
                lookup(t0 + 2 + k * 5.5, "192.0.2.35", name, rcode="NXDOMAIN", answer=False)
        # exfil upload from .29
        if exfil_m <= m < exfil_m + 8:
            add_conn(t0 + 20, "192.0.2.29", EXFIL_DST, 443, "tcp", "ssl", 19_500_000 + rnd.randint(0, 900_000),
                     42_000, dur=38.0)

    s = _iso_min
    scen = Scenario(name="office", seed=seed, start=s(base), minutes=minutes, hosts=lab)
    scen.incidents = [
        Incident("beacon", "192.0.2.41", s(at(beacon_from)), s(at(minutes)), ["beacon_periodicity", "signature"],
                 dst_ip=BEACON_DST, note="camera telemetry to a destination no other host uses"),
        Incident("port_scan", "192.0.2.23", s(at(scan_m)), s(at(scan_m + 1)),
                 ["signature", "baseline_anomaly", "ml_anomaly"], note="REJ sweep of 120 host/port pairs"),
        Incident("dns_tunnel", "192.0.2.27", s(at(tunnel_m)), s(at(tunnel_m + 8)), ["dns_tunnel", "ml_anomaly"],
                 note="long base32 labels under t.exfil-lab.test"),
        Incident("dga_nxdomain", "192.0.2.35", s(at(dga_m)), s(at(dga_m + 3)), ["nxdomain_burst", "ml_anomaly"],
                 note="30 random names, all NXDOMAIN"),
        Incident("exfil_upload", "192.0.2.29", s(at(exfil_m)), s(at(exfil_m + 8)), ["upload_volume", "ml_anomaly"],
                 dst_ip=EXFIL_DST, note="~160 MB out, little back"),
        Incident("legacy_tls", "192.0.2.38", s(at(4)), s(at(minutes)), ["tls_legacy"], dst_ip=LEGACY_DST,
                 note="printer talks TLSv1.0 to its cloud service"),
        Incident("benign_backup", "192.0.2.50", s(at(backup_m)), s(at(backup_m + 6)), [], malicious=False,
                 dst_ip=NAS, note="scheduled backup to the internal NAS"),
        Incident("benign_update_wave", "*", s(at(update_m)), s(at(update_m + 2)), [], malicious=False,
                 dst_ip=CDN, note="every host updates from one CDN at once"),
        Incident("benign_ntp", "*", s(at(0)), s(at(minutes)), [], malicious=False, dst_ip=GATEWAY,
                 note="periodic NTP shared by every host"),
    ]
    scen.coverage = {"degraded": [s(at(m)) for m in sorted(lossy)], "no_data": [s(at(m)) for m in sorted(silent)]}
    files = {"conn.log": conn, "dns.log": dns, "ssl.log": ssl, "capture_loss.log": loss, "eve.json": eve}
    scen.counts = {k: len(v) for k, v in files.items()}
    return scen, files


def write(out: Path, scen: Scenario, files: dict[str, list]) -> dict[str, int]:
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in files.items():
        key = "timestamp" if name == "eve.json" else "ts"
        rows.sort(key=lambda r: f"{r[key]:020.6f}" if isinstance(r[key], float) else str(r[key]))
        with open(out / name, "w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    (out / "labels.json").write_text(json.dumps(scen.labels(), indent=2) + "\n", encoding="utf-8")
    return scen.counts


def generate(out: str | Path, **kwargs) -> Scenario:
    scen, files = office(**kwargs)
    write(Path(out), scen, files)
    return scen


def load_labels(directory: str | Path) -> dict:
    return json.loads((Path(directory) / "labels.json").read_text(encoding="utf-8"))
