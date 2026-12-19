"""Investigations, evidence graph, asset detail and exports (plan C010/C015)."""

import pytest

from netsentinel import casework


def _det(office, kind):
    return next(d for d in casework.list_detections(office["conn"], office["ws"]) if d["kind"] == kind)


def test_investigation_lifecycle(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    beacon, upload = _det(office_copy, "beacon_periodicity"), _det(office_copy, "upload_volume")
    inv = casework.create_investigation(c, ws, title="Host .41 beaconing", detection_ids=[beacon["id"]], actor="t")
    assert inv["status"] == "open" and len(inv["detections"]) == 1
    inv = casework.add_to_investigation(c, ws, inv["id"], upload["id"], actor="t")
    inv = casework.add_to_investigation(c, ws, inv["id"], upload["id"], actor="t")  # idempotent
    assert len(inv["detections"]) == 2
    inv = casework.add_note(c, ws, inv["id"], body="Asked the owner about the upload.", actor="t")
    assert [t["kind"] for t in inv["timeline"]].count("note") == 1
    closed = casework.set_investigation_status(c, ws, inv["id"], status="closed", expected_version=inv["version"],
                                               actor="t")
    assert closed["status"] == "closed" and closed["version"] == inv["version"] + 1
    with pytest.raises(casework.VersionConflict) as err:
        casework.set_investigation_status(c, ws, inv["id"], status="open", expected_version=inv["version"], actor="t")
    assert err.value.latest == closed["version"]
    listed = casework.list_investigations(c, ws)
    assert listed[0]["detections"] == 2 and listed[0]["notes"] == 1


@pytest.mark.parametrize("title", ["", "ab", "x" * 121])
def test_investigation_title_bounds(office_copy, title):
    with pytest.raises(ValueError, match="title"):
        casework.create_investigation(office_copy["conn"], office_copy["ws"], title=title, detection_ids=None,
                                      actor="t")


def test_investigation_unknown_detection(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    inv = casework.create_investigation(c, ws, title="Unknown", detection_ids=None, actor="t")
    with pytest.raises(casework.NotFound):
        casework.add_to_investigation(c, ws, inv["id"], "missing", actor="t")
    with pytest.raises(casework.NotFound):
        casework.get_investigation(c, ws, "missing")


def test_bad_status(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    inv = casework.create_investigation(c, ws, title="Status", detection_ids=None, actor="t")
    with pytest.raises(ValueError, match="open or closed"):
        casework.set_investigation_status(c, ws, inv["id"], status="done", expected_version=1, actor="t")


def test_note_strips_control_characters(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    inv = casework.create_investigation(c, ws, title="Ctrl", detection_ids=None, actor="t")
    inv = casework.add_note(c, ws, inv["id"], body="hello\x00\x1b[31m world", actor="t")
    assert "\x00" not in inv["notes"][0]["body"] and "\x1b" not in inv["notes"][0]["body"]


def test_evidence_graph_links_detection_addresses_and_events(office):
    d = _det(office, "beacon_periodicity")
    g = casework.evidence_graph(office["conn"], office["ws"], d["id"])
    types = {n["type"] for n in g["nodes"]}
    assert {"detection", "address", "event"} <= types
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])


def test_asset_detail(office):
    d = _det(office, "beacon_periodicity")
    a = casework.asset_detail(office["conn"], office["ws"], d["src_ip"])
    assert a["address"] == d["src_ip"] and a["detections"]
    assert any(p["address"] == d["dst_ip"] for p in a["top_peers"])


def test_review_rejects_unknown_disposition(office_copy):
    d = _det(office_copy, "tls_legacy")
    with pytest.raises(ValueError, match="disposition"):
        casework.add_review(office_copy["conn"], office_copy["ws"], d["id"], expected_version=d["review_version"],
                            disposition="true_positive", reason="x", actor="t")


def test_review_updates_status(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    d = _det(office_copy, "tls_legacy")
    casework.add_review(c, ws, d["id"], expected_version=d["review_version"], disposition="benign",
                        reason="Old printer, replacement ordered.", actor="t")
    assert casework.detection_detail(c, ws, d["id"])["status"] == "benign"


def test_redacted_export_pseudonymises_addresses_and_withholds_names(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    d = _det(office_copy, "dns_tunnel")
    exp = casework.create_export(c, ws, detection_ids=[d["id"]], redact=True, actor="t")
    text = str(exp)
    assert d["src_ip"] not in text and "[withheld]" in text
    raw = casework.create_export(c, ws, detection_ids=[d["id"]], redact=False, actor="t")
    assert d["src_ip"] in str(raw)


def test_scrub_names_nested():
    out = casework.scrub_names({"a": [{"query": "x.example"}, {"sni": "y"}], "n": 1})
    assert out["a"][0]["query"] == "[withheld]" and out["n"] == 1
