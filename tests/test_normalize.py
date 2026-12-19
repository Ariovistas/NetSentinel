import json

import pytest

from netsentinel import schema
from netsentinel.schema import Reject, normalize

TS = 1772445605.0


def conn(**over):
    rec = {"ts": TS, "uid": "C1", "id.orig_h": "192.0.2.10", "id.orig_p": 51544, "id.resp_h": "198.51.100.20",
           "id.resp_p": 443, "proto": "tcp", "orig_bytes": 10, "resp_bytes": 20, "duration": 1.5}
    rec.update(over)
    return rec


def test_ipv4_conn_typed_output():
    n = normalize("zeek.conn", conn(), False)
    assert (n.src_ip, n.src_port, n.dst_ip, n.dst_port, n.transport) == ("192.0.2.10", 51544, "198.51.100.20", 443, "tcp")
    assert n.observed_us == 1772445605_000000 and n.duration_us == 1_500_000
    assert n.details["orig_bytes"] == 10 and n.community_id == "1:gZLrjjhNy2wq7hXyaKmVuWLnNTg="


def test_ipv6_is_canonicalised():
    n = normalize("zeek.conn", conn(**{"id.orig_h": "2001:0db8:0000::0010"}), False)
    assert n.src_ip == "2001:db8::10"


def test_missing_counters_stay_unknown_not_zero():
    rec = conn()
    del rec["orig_bytes"], rec["duration"]
    n = normalize("zeek.conn", rec, False)
    assert n.details["orig_bytes"] is None
    assert "bytes_unknown" in n.quality_flags and "duration_unknown" in n.quality_flags


def test_null_port_and_unknown_protocol():
    n = normalize("zeek.conn", conn(**{"id.resp_p": None, "proto": "gre"}), False)
    assert n.dst_port is None and n.transport == "other" and n.community_id is None


@pytest.mark.parametrize("over,code", [
    ({"id.orig_h": "999.1.1.1"}, "invalid_ip"),
    ({"id.resp_p": 70000}, "invalid_port"),
    ({"id.resp_p": True}, "invalid_port"),
    ({"orig_bytes": -1}, "invalid_counter"),
    ({"orig_bytes": 2**60}, "invalid_counter"),
    ({"duration": float("inf")}, "invalid_duration"),
    ({"ts": None}, "missing_timestamp"),
    ({"ts": 12.0}, "implausible_timestamp"),
    ({"ts": "2026-03-02T10:00:00"}, "timestamp_without_zone"),
    ({"conn_state": "x" * 500}, "string_too_long"),
])
def test_invalid_known_fields_are_rejected_with_reason(over, code):
    with pytest.raises(Reject) as err:
        normalize("zeek.conn", conn(**over), False)
    assert err.value.code == code


def test_deep_nesting_is_bounded():
    deep = {"a": 1}
    for _ in range(50):
        deep = {"x": deep}
    with pytest.raises(Reject) as err:
        normalize("zeek.conn", conn(extra=deep), False)
    assert err.value.code == "too_deep"


def test_unknown_fields_counted_by_name_only():
    n = normalize("zeek.conn", conn(payload="aHVudGVyMg==", password="hunter2"), False)
    assert n.unknown_fields == ["password", "payload"]
    assert "hunter2" not in json.dumps(n.details)


def test_eve_alert_keeps_rule_identity_and_drops_payload():
    rec = {"timestamp": "2026-03-02T10:00:05.300000+0000", "flow_id": 1, "event_type": "alert",
           "src_ip": "192.0.2.10", "src_port": 1, "dest_ip": "198.51.100.20", "dest_port": 443, "proto": "TCP",
           "alert": {"action": "allowed", "signature_id": 9, "rev": 2, "signature": "t", "severity": 2},
           "payload": "c2VjcmV0", "http": {"url": "/?token=abc"}}
    n = normalize("suricata.eve", rec, False)
    assert n.details["signature_id"] == 9 and n.details["observed_action"] == "allowed"
    assert n.observed_us == 1772445605_300000
    assert sorted(n.unknown_fields) == ["http", "payload"]
    assert "c2VjcmV0" not in json.dumps(n.details) and "token" not in json.dumps(n.details)


def test_names_withheld_unless_policy_allows():
    rec = {"ts": "2026-03-02T10:00:04Z", "uid": "C", "id.orig_h": "192.0.2.10", "id.orig_p": 1,
           "id.resp_h": "198.51.100.53", "id.resp_p": 53, "proto": "udp", "query": "a.example.test",
           "answers": ["198.51.100.20", "cname.example.test"]}
    withheld = normalize("zeek.dns", rec, False)
    assert "query" not in withheld.details and "name_withheld_by_policy" in withheld.quality_flags
    kept = normalize("zeek.dns", rec, True)
    assert kept.details["query"] == "a.example.test"
    assert kept.details["answer_addrs"] == ["198.51.100.20"]  # only typed address answers


def test_unsupported_eve_type_and_stream():
    with pytest.raises(Reject) as err:
        normalize("suricata.eve", {"event_type": "fileinfo", "timestamp": "2026-03-02T10:00:00Z"}, False)
    assert err.value.code == "unsupported_event_type"
    with pytest.raises(Reject):
        normalize("zeek.http", {}, False)


def test_content_hash_is_stable():
    a = schema.content_hash(normalize("zeek.conn", conn(), False))
    b = schema.content_hash(normalize("zeek.conn", dict(reversed(list(conn().items()))), False))
    assert a == b
