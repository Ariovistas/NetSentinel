"""Canonical event v1: validation, normalization and the privacy allowlist (plan C005).

Every supported source record is mapped to one canonical event. Only allowlisted fields survive.
Unknown fields are counted as schema diagnostics by *name only*; their values are never stored.
Invalid known fields reject the record with a typed reason code.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .communityid import community_id

SCHEMA_VERSION = "ns.event.v1"

MAX_STRING = 256
MAX_DEPTH = 6
MAX_COUNTER = 2**53
MIN_TS_US = 946_684_800 * 1_000_000  # 2000-01-01T00:00:00Z
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

STREAMS = {
    "zeek.conn": "zeek-json-v1",
    "zeek.dns": "zeek-json-v1",
    "zeek.ssl": "zeek-json-v1",
    "zeek.capture_loss": "zeek-json-v1",
    "suricata.eve": "eve-json-v1",
}

TRANSPORTS = {"tcp", "udp", "icmp", "icmp6", "sctp"}
EVE_EVENT_TYPES = {"flow", "alert", "dns", "tls"}


class Reject(Exception):
    """A record failed validation. ``code`` is a stable, typed reason."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Normalized:
    record_type: str
    observed_us: int
    duration_us: int | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    transport: str = "unknown"
    app_proto: str | None = None
    community_id: str | None = None
    source_flow_id: str | None = None
    quality_flags: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    unknown_fields: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- primitives

def depth(value, level: int = 0) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(value, dict):
        return max([depth(v, level + 1) for v in value.values()] or [level + 1])
    if isinstance(value, list):
        return max([depth(v, level + 1) for v in value] or [level + 1])
    return level


def parse_ip(value) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise Reject("invalid_ip")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        raise Reject("invalid_ip") from None


def parse_port(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise Reject("invalid_port")
    return value


def parse_counter(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNTER:
        raise Reject("invalid_counter")
    return value


def parse_seconds_us(value) -> int | None:
    """Checked seconds -> microseconds conversion (Zeek durations, rtt)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Reject("invalid_duration")
    if not math.isfinite(value) or value < 0 or value > 10 * 365 * 86400:
        raise Reject("invalid_duration")
    return int(round(value * 1_000_000))


def parse_text(value, limit: int = MAX_STRING) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise Reject("invalid_text")
    if len(value) > limit:
        raise Reject("string_too_long")
    return value


def parse_timestamp_us(value) -> int:
    """Accept Zeek epoch floats, Zeek ISO strings and EVE timestamps; return UTC microseconds."""
    if value is None:
        raise Reject("missing_timestamp")
    if isinstance(value, bool):
        raise Reject("invalid_timestamp")
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise Reject("invalid_timestamp")
        us = int(round(value * 1_000_000))
    elif isinstance(value, str) and len(value) <= 40:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # EVE writes +0000 without a colon.
        if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit():
            text = text[:-2] + ":" + text[-2:]
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            raise Reject("invalid_timestamp") from None
        if dt.tzinfo is None:
            raise Reject("timestamp_without_zone")
        us = (dt - _EPOCH) // timedelta(microseconds=1)
    else:
        raise Reject("invalid_timestamp")
    if us < MIN_TS_US:
        raise Reject("implausible_timestamp")
    upper = int((datetime.now(UTC).timestamp() + 86_400) * 1_000_000)
    if us > upper:
        raise Reject("implausible_timestamp")
    return us


def iso_us(us: int) -> str:
    dt = datetime.fromtimestamp(us // 1_000_000, tz=UTC).replace(microsecond=us % 1_000_000)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_transport(value) -> str:
    if value is None:
        return "unknown"
    if not isinstance(value, str) or len(value) > 16:
        raise Reject("invalid_transport")
    lowered = value.lower()
    if lowered in ("ipv6-icmp", "icmpv6"):
        lowered = "icmp6"
    return lowered if lowered in TRANSPORTS else "other"


def _unknown(record: dict, allowed: set[str]) -> list[str]:
    return sorted(k[:48] for k in record if k not in allowed)


def _require_object(value, code: str = "not_object") -> dict:
    if not isinstance(value, dict):
        raise Reject(code)
    return value


# --------------------------------------------------------------------------- Zeek

_ZEEK_ID = {"id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"}
_ZEEK_CONN = {"ts", "uid", "proto", "service", "duration", "orig_bytes", "resp_bytes",
              "conn_state", "history", "orig_pkts", "resp_pkts", "missed_bytes",
              "local_orig", "local_resp", "community_id", "orig_ip_bytes", "resp_ip_bytes"} | _ZEEK_ID
_ZEEK_DNS = {"ts", "uid", "proto", "trans_id", "query", "qtype", "qtype_name", "rcode",
             "rcode_name", "answers", "rtt", "AA", "TC", "RD", "RA", "Z", "TTLs", "rejected",
             "qclass", "qclass_name"} | _ZEEK_ID
_ZEEK_SSL = {"ts", "uid", "version", "server_name", "established", "resumed", "cipher",
             "curve", "next_protocol", "ssl_history"} | _ZEEK_ID
_ZEEK_LOSS = {"ts", "ts_delta", "peer", "gaps", "acks", "percent_lost"}


def _zeek_tuple(rec: dict, n: Normalized) -> None:
    n.src_ip = parse_ip(rec.get("id.orig_h"))
    n.src_port = parse_port(rec.get("id.orig_p"))
    n.dst_ip = parse_ip(rec.get("id.resp_h"))
    n.dst_port = parse_port(rec.get("id.resp_p"))
    n.source_flow_id = parse_text(rec.get("uid"), 64)


def normalize_zeek(stream: str, rec: dict, retain_names: bool) -> Normalized:
    kind = stream.split(".", 1)[1]
    ts = parse_timestamp_us(rec.get("ts"))
    n = Normalized(record_type=kind, observed_us=ts)

    if kind == "conn":
        n.unknown_fields = _unknown(rec, _ZEEK_CONN)
        _zeek_tuple(rec, n)
        n.transport = parse_transport(rec.get("proto"))
        n.app_proto = parse_text(rec.get("service"), 64)
        n.duration_us = parse_seconds_us(rec.get("duration"))
        details = {
            "conn_state": parse_text(rec.get("conn_state"), 16),
            "history": parse_text(rec.get("history"), 64),
            "orig_bytes": parse_counter(rec.get("orig_bytes")),
            "resp_bytes": parse_counter(rec.get("resp_bytes")),
            "orig_pkts": parse_counter(rec.get("orig_pkts")),
            "resp_pkts": parse_counter(rec.get("resp_pkts")),
            "missed_bytes": parse_counter(rec.get("missed_bytes")),
        }
        if details["orig_bytes"] is None or details["resp_bytes"] is None:
            n.quality_flags.append("bytes_unknown")
        if n.duration_us is None:
            n.quality_flags.append("duration_unknown")
        n.details = details
        n.community_id = rec.get("community_id") if _valid_cid(rec.get("community_id")) else None
    elif kind == "dns":
        n.unknown_fields = _unknown(rec, _ZEEK_DNS)
        _zeek_tuple(rec, n)
        n.transport = parse_transport(rec.get("proto"))
        n.app_proto = "dns"
        answers = rec.get("answers")
        typed_answers = []
        if isinstance(answers, list):
            for item in answers[:32]:
                try:
                    typed_answers.append(ipaddress.ip_address(item).compressed)
                except (ValueError, TypeError):
                    continue  # only approved typed address records are retained
        n.details = {
            "qtype": parse_text(rec.get("qtype_name"), 16),
            "rcode": parse_text(rec.get("rcode_name"), 16),
            "rtt_us": parse_seconds_us(rec.get("rtt")),
            "answer_addrs": typed_answers,
        }
        query = parse_text(rec.get("query"), 253)
        if retain_names and query is not None:
            n.details["query"] = query
        elif query is not None:
            n.quality_flags.append("name_withheld_by_policy")
    elif kind == "ssl":
        n.unknown_fields = _unknown(rec, _ZEEK_SSL)
        _zeek_tuple(rec, n)
        n.transport = "tcp"
        n.app_proto = "tls"
        established = rec.get("established")
        n.details = {
            "version": parse_text(rec.get("version"), 16),
            "established": established if isinstance(established, bool) else None,
        }
        sni = parse_text(rec.get("server_name"), 253)
        if retain_names and sni is not None:
            n.details["server_name"] = sni
        elif sni is not None:
            n.quality_flags.append("name_withheld_by_policy")
    elif kind == "capture_loss":
        n.unknown_fields = _unknown(rec, _ZEEK_LOSS)
        pct = rec.get("percent_lost")
        if isinstance(pct, bool) or not isinstance(pct, (int, float)) or not 0 <= pct <= 100:
            raise Reject("invalid_counter")
        n.duration_us = parse_seconds_us(rec.get("ts_delta"))
        if n.duration_us is None or n.duration_us == 0:
            raise Reject("invalid_duration")
        n.details = {
            "peer": parse_text(rec.get("peer"), 64),
            "gaps": parse_counter(rec.get("gaps")),
            "acks": parse_counter(rec.get("acks")),
            "percent_lost": float(pct),
        }
    else:  # pragma: no cover - streams are validated by the caller
        raise Reject("unsupported_stream")
    _fill_community_id(n)
    return n


# --------------------------------------------------------------------------- Suricata EVE

_EVE_TOP = {"timestamp", "flow_id", "in_iface", "event_type", "src_ip", "src_port", "dest_ip",
            "dest_port", "proto", "app_proto", "community_id", "pcap_cnt", "tx_id", "host",
            "vlan", "flow", "alert", "dns", "tls", "direction"}
_EVE_FLOW = {"pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient", "start",
             "end", "age", "state", "reason", "alerted"}
_EVE_ALERT = {"action", "gid", "signature_id", "rev", "signature", "category", "severity",
              "metadata"}
_EVE_DNS = {"type", "id", "rrname", "rrtype", "rcode", "version", "flags", "qr", "rd", "ra",
            "queries", "answers", "grouped", "authorities"}
_EVE_TLS = {"version", "sni", "subject", "issuerdn", "serial", "fingerprint", "notbefore",
            "notafter", "ja3", "ja3s", "ja4"}


def normalize_eve(rec: dict, retain_names: bool) -> Normalized:
    event_type = rec.get("event_type")
    if event_type not in EVE_EVENT_TYPES:
        raise Reject("unsupported_event_type")
    n = Normalized(record_type=event_type, observed_us=parse_timestamp_us(rec.get("timestamp")))
    n.unknown_fields = _unknown(rec, _EVE_TOP)
    n.src_ip = parse_ip(rec.get("src_ip"))
    n.dst_ip = parse_ip(rec.get("dest_ip"))
    n.src_port = parse_port(rec.get("src_port"))
    n.dst_port = parse_port(rec.get("dest_port"))
    n.transport = parse_transport(rec.get("proto"))
    n.app_proto = parse_text(rec.get("app_proto"), 64)
    flow_id = rec.get("flow_id")
    if flow_id is not None:
        if isinstance(flow_id, bool) or not isinstance(flow_id, int) or flow_id < 0:
            raise Reject("invalid_flow_id")
        n.source_flow_id = str(flow_id)
    if _valid_cid(rec.get("community_id")):
        n.community_id = rec["community_id"]

    sub = rec.get(event_type)
    if event_type == "flow":
        sub = _require_object(sub, "missing_flow_object")
        n.unknown_fields += [f"flow.{k}" for k in _unknown(sub, _EVE_FLOW)]
        n.details = {
            "pkts_toserver": parse_counter(sub.get("pkts_toserver")),
            "pkts_toclient": parse_counter(sub.get("pkts_toclient")),
            "bytes_toserver": parse_counter(sub.get("bytes_toserver")),
            "bytes_toclient": parse_counter(sub.get("bytes_toclient")),
            "state": parse_text(sub.get("state"), 32),
            "reason": parse_text(sub.get("reason"), 32),
        }
        if sub.get("start") is not None and sub.get("end") is not None:
            start, end = parse_timestamp_us(sub["start"]), parse_timestamp_us(sub["end"])
            if end >= start:
                n.duration_us = end - start
    elif event_type == "alert":
        sub = _require_object(sub, "missing_alert_object")
        n.unknown_fields += [f"alert.{k}" for k in _unknown(sub, _EVE_ALERT)]
        sid = sub.get("signature_id")
        if isinstance(sid, bool) or not isinstance(sid, int) or sid < 0:
            raise Reject("invalid_signature_id")
        severity = sub.get("severity")
        if severity is not None and (isinstance(severity, bool) or severity not in (1, 2, 3, 4)):
            raise Reject("invalid_severity")
        n.details = {
            "signature_id": sid,
            "rev": parse_counter(sub.get("rev")),
            "gid": parse_counter(sub.get("gid")),
            "signature": parse_text(sub.get("signature")),
            "category": parse_text(sub.get("category"), 128),
            "severity": severity,
            # In passive mode an alert is a rule match, never a block. Keep what the sensor said.
            "observed_action": parse_text(sub.get("action"), 16),
        }
    elif event_type == "dns":
        sub = _require_object(sub, "missing_dns_object")
        n.unknown_fields += [f"dns.{k}" for k in _unknown(sub, _EVE_DNS)]
        n.app_proto = "dns"
        n.details = {
            "dns_type": parse_text(sub.get("type"), 16),
            "rrtype": parse_text(sub.get("rrtype"), 16),
            "rcode": parse_text(sub.get("rcode"), 16),
        }
        rrname = parse_text(sub.get("rrname"), 253)
        if retain_names and rrname is not None:
            n.details["query"] = rrname
        elif rrname is not None:
            n.quality_flags.append("name_withheld_by_policy")
    elif event_type == "tls":
        sub = _require_object(sub, "missing_tls_object")
        # Certificate content (subject, issuer, serial, fingerprints) is never retained.
        n.app_proto = "tls"
        n.details = {"version": parse_text(sub.get("version"), 32)}
        sni = parse_text(sub.get("sni"), 253)
        if retain_names and sni is not None:
            n.details["server_name"] = sni
        elif sni is not None:
            n.quality_flags.append("name_withheld_by_policy")
    _fill_community_id(n)
    return n


# --------------------------------------------------------------------------- shared

def _valid_cid(value) -> bool:
    return isinstance(value, str) and value.startswith("1:") and len(value) == 30


def _fill_community_id(n: Normalized) -> None:
    if n.community_id is None and n.src_ip and n.dst_ip:
        cid = community_id(n.src_ip, n.dst_ip, n.transport, n.src_port, n.dst_port)
        if cid:
            n.community_id = cid
            n.quality_flags.append("community_id_computed")


def normalize(stream: str, raw, retain_names: bool) -> Normalized:
    if stream not in STREAMS:
        raise Reject("unsupported_stream")
    rec = _require_object(raw)
    if depth(rec) > MAX_DEPTH:
        raise Reject("too_deep")
    if stream == "suricata.eve":
        return normalize_eve(rec, retain_names)
    return normalize_zeek(stream, rec, retain_names)


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def content_hash(n: Normalized) -> str:
    body = {
        "record_type": n.record_type, "observed_us": n.observed_us, "duration_us": n.duration_us,
        "src_ip": n.src_ip, "src_port": n.src_port, "dst_ip": n.dst_ip, "dst_port": n.dst_port,
        "transport": n.transport, "app_proto": n.app_proto, "community_id": n.community_id,
        "source_flow_id": n.source_flow_id, "details": n.details,
    }
    return "sha256:" + hashlib.sha256(canonical_json(body).encode()).hexdigest()
