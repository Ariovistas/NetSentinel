"""Generate the synthetic home-lab dataset in fixtures/lab/ (seeded, so output is reproducible).

Everything here is made up: documentation address ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32), *.example.test names and fixed timestamps. No real capture.

Scripted stories in the 40 minutes from 2026-03-09 18:00 UTC:
* 192.0.2.31 (a smart TV) contacts 203.0.113.66:8443 every minute; Suricata matches a test rule twice.
* 192.0.2.23 (a workstation) sweeps 10 ports on 10 lab hosts at 18:27; Suricata matches a test rule.
* 18:20-18:21 the sensor reports packet loss (degraded coverage).
* 18:30 the sensor is silent: no events and no health sample (no data, not zero traffic).

Usage: python scripts/make_lab_fixture.py [output_dir]
"""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from pathlib import Path

BASE = datetime(2026, 3, 9, 18, 0, tzinfo=UTC).timestamp()
MINUTES = 40
GATEWAY = "192.0.2.1"
EXTERNAL = ["198.51.100.20", "198.51.100.21", "198.51.100.35", "198.51.100.48", "203.0.113.10",
            "203.0.113.25"]
NAMES = ["news.example.test", "mail.example.test", "video.example.test", "docs.example.test",
         "updates.example.test", "maps.example.test"]
BEACON_DST = "203.0.113.66"
SWEEP_TARGETS = [f"192.0.2.{n}" for n in range(40, 50)]
SWEEP_PORTS = [22, 23, 80, 135, 139, 443, 445, 3389, 5900, 8080]


def iso(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000"


def main(out: Path) -> None:
    rnd = random.Random(27)
    conn, dns, ssl, eve, loss = [], [], [], [], []
    uid_n = [0]
    flow_n = [700000]

    def uid() -> str:
        uid_n[0] += 1
        return f"CL{uid_n[0]:05d}"

    def add_conn(ts, src, sport, dst, dport, proto, service, ob, rb, state="SF", dur=None):
        rec = {"ts": round(ts, 6), "uid": uid(), "id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst,
               "id.resp_p": dport, "proto": proto, "conn_state": state}
        if service:
            rec["service"] = service
        if dur is not None:
            rec["duration"] = dur
        if ob is not None:
            rec.update(orig_bytes=ob, resp_bytes=rb, orig_pkts=max(1, ob // 500), resp_pkts=max(1, rb // 500))
        conn.append(rec)
        return rec

    def tls(ts, src, dst, name, ob, rb, with_flow=False):
        sport = rnd.randint(40000, 60999)
        rec = add_conn(ts, src, sport, dst, 443 if dst != BEACON_DST else 8443, "tcp", "ssl", ob, rb,
                       dur=round(rnd.uniform(0.2, 4.0), 3))
        ssl.append({"ts": iso(ts + 0.05).replace("+0000", "Z"), "uid": rec["uid"], "id.orig_h": src,
                    "id.orig_p": sport, "id.resp_h": dst, "id.resp_p": rec["id.resp_p"],
                    "version": "TLSv13", "server_name": name, "established": True})
        if with_flow:
            flow_n[0] += 1
            eve.append({"timestamp": iso(ts + rec["duration"] + 1), "flow_id": flow_n[0], "event_type": "flow",
                        "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": rec["id.resp_p"],
                        "proto": "TCP", "app_proto": "tls",
                        "flow": {"pkts_toserver": rec["orig_pkts"] + 3, "pkts_toclient": rec["resp_pkts"] + 3,
                                 "bytes_toserver": ob + 400, "bytes_toclient": rb + 400, "start": iso(ts),
                                 "end": iso(ts + rec["duration"]), "state": "closed", "reason": "timeout",
                                 "alerted": False}})
        return rec, sport, flow_n[0]

    def lookup(ts, src, name):
        sport = rnd.randint(30000, 39999)
        rec = add_conn(ts, src, sport, GATEWAY, 53, "udp", "dns", 45, 110, dur=0.01)
        dns.append({"ts": iso(ts).replace("+0000", "Z"), "uid": rec["uid"], "id.orig_h": src, "id.orig_p": sport,
                    "id.resp_h": GATEWAY, "id.resp_p": 53, "proto": "udp", "query": name, "qtype_name": "A",
                    "rcode_name": "NOERROR", "rtt": 0.012, "answers": [rnd.choice(EXTERNAL)]})

    for m in range(MINUTES):
        t0 = BASE + m * 60
        if m == 30:
            continue  # sensor outage: no events and no health sample
        pct = {20: 1.8, 21: 3.1}.get(m, 0.0)
        loss.append({"ts": iso(t0 + 60).replace("+0000", "Z"), "ts_delta": 60.0, "peer": "zeek-lab-1",
                     "gaps": int(pct * 10), "acks": 1000, "percent_lost": pct})

        # laptop: browsing
        for _ in range(rnd.randint(3, 7)):
            ts = t0 + rnd.uniform(0, 59)
            name = rnd.choice(NAMES)
            lookup(ts, "192.0.2.21", name)
            tls(ts + 0.1, "192.0.2.21", rnd.choice(EXTERNAL), name, rnd.randint(800, 4000),
                rnd.randint(4000, 90000), with_flow=rnd.random() < 0.3)
        if m % 4 == 1:
            add_conn(t0 + rnd.uniform(0, 59), "192.0.2.21", rnd.randint(49152, 65000), "192.0.2.50", 445, "tcp",
                     "smb", rnd.randint(2000, 9000), rnd.randint(20000, 400000), dur=round(rnd.uniform(1, 20), 2))
        if m % 6 == 2:
            add_conn(t0 + rnd.uniform(0, 59), "2001:db8::21", rnd.randint(49152, 65000), "2001:db8:5::80", 443,
                     "tcp", "ssl", rnd.randint(500, 2000), rnd.randint(2000, 20000), dur=0.8)
        # phone
        for _ in range(rnd.randint(1, 3)):
            ts = t0 + rnd.uniform(0, 59)
            name = rnd.choice(NAMES)
            lookup(ts, "192.0.2.22", name)
            tls(ts + 0.1, "192.0.2.22", rnd.choice(EXTERNAL), name, rnd.randint(500, 2500), rnd.randint(2000, 40000))
        # workstation
        for _ in range(rnd.randint(2, 5)):
            ts = t0 + rnd.uniform(0, 59)
            tls(ts, "192.0.2.23", rnd.choice(EXTERNAL), rnd.choice(NAMES), rnd.randint(600, 3000),
                rnd.randint(3000, 50000))
        if m == 27:
            sweep_t = t0 + 12
            for i, (host, port) in enumerate((h, p) for h in SWEEP_TARGETS for p in SWEEP_PORTS):
                ts = sweep_t + i * 0.05
                sport = 51000 + i
                open_port = port in (80, 443) and host == "192.0.2.45"
                add_conn(ts, "192.0.2.23", sport, host, port, "tcp", None, 0 if not open_port else 120,
                         0 if not open_port else 300, state="SF" if open_port else "REJ",
                         dur=0.001 if not open_port else 0.2)
                if i in (5, 40, 85):
                    eve.append({"timestamp": iso(ts + 0.01), "flow_id": 800000 + i, "event_type": "alert",
                                "src_ip": "192.0.2.23", "src_port": sport, "dest_ip": host, "dest_port": port,
                                "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": 9000101,
                                                          "rev": 1, "signature": "NS-TEST synthetic internal port sweep",
                                                          "category": "Attempted Information Leak", "severity": 2}})
        # smart TV beacon, once a minute
        ts = t0 + 7 + rnd.uniform(-0.3, 0.3)
        rec, sport, flow_id = tls(ts, "192.0.2.31", BEACON_DST, "telemetry.example.test", 410, 1260, with_flow=True)
        if m in (12, 14, 33):
            eve.append({"timestamp": iso(ts + 0.2), "flow_id": flow_id, "event_type": "alert", "src_ip": "192.0.2.31",
                        "src_port": sport, "dest_ip": BEACON_DST, "dest_port": 8443, "proto": "TCP",
                        "app_proto": "tls",
                        "alert": {"action": "allowed", "gid": 1, "signature_id": 9000102, "rev": 2,
                                  "signature": "NS-TEST synthetic periodic beacon to rare destination",
                                  "category": "Potentially Bad Traffic", "severity": 3}})
        # gateway ICMP health check
        add_conn(t0 + 30, GATEWAY, 8, "198.51.100.1", 0, "icmp", None, 64, 64, state="OTH", dur=0.004)

    out.mkdir(parents=True, exist_ok=True)
    for name, rows, key in (("conn.log", conn, "ts"), ("dns.log", dns, "ts"), ("ssl.log", ssl, "ts"),
                            ("capture_loss.log", loss, "ts"), ("eve.json", eve, "timestamp")):
        rows.sort(key=lambda r: str(r[key]) if isinstance(r[key], str) else f"{r[key]:020.6f}")
        with open(out / name, "w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                fh.write(json.dumps(r, separators=(",", ":")) + "\n")
        print(f"{name:18} {len(rows):5} lines")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "fixtures" / "lab")
