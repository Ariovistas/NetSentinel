"""Rule and rarity detectors over the labelled office scenario (plan C011/C012)."""

import pytest

from netsentinel import analysis, casework, detect, evaluation, features, rarity


def dets(office, kind=None):
    items = casework.list_detections(office["conn"], office["ws"])
    return [d for d in items if kind is None or d["kind"] == kind]


def incident(office, label):
    return next(i for i in office["labels"]["incidents"] if i["label"] == label)


def test_every_labelled_incident_is_caught(office):
    rep = evaluation.incident_report(dets(office), office["labels"])
    assert rep["incident_recall"] == 1.0
    assert all(r["expected_family_hit"] for r in rep["incidents"]), rep["incidents"]


@pytest.mark.parametrize("kind", ["beacon_periodicity", "dns_tunnel", "nxdomain_burst", "tls_legacy",
                                  "upload_volume", "signature"])
def test_rule_families_have_no_false_positives(office, kind):
    rep = evaluation.incident_report(dets(office), office["labels"])
    fam = rep["families"][kind]
    assert fam["detections"] >= 1 and fam["precision"] == 1.0, fam


def test_beacon_facts_describe_the_series(office):
    inc = incident(office, "beacon")
    d = next(d for d in dets(office, "beacon_periodicity") if d["src_ip"] == inc["src_ip"])
    assert 50 <= d["facts"]["median_interval_s"] <= 70
    assert d["facts"]["regular_fraction"] >= 0.8 and d["facts"]["lab_hosts_using_destination"] <= 2
    assert d["dst_ip"] == inc["dst_ip"] and d["policy_version"] == rarity.BEACON_POLICY


def test_update_wave_to_shared_cdn_is_not_a_beacon(office):
    cdn = next(i for i in office["labels"]["incidents"] if i["label"] == "benign_update_wave")["dst_ip"]
    assert not [d for d in dets(office, "beacon_periodicity") if d["dst_ip"] == cdn]


def test_dns_tunnel_facts(office):
    d = dets(office, "dns_tunnel")[0]
    assert d["src_ip"] == incident(office, "dns_tunnel")["src_ip"]
    assert d["facts"]["queries"] >= 20 and d["facts"]["mean_label_entropy_bits"] >= 3.5


def test_nxdomain_and_upload_facts(office):
    nx = dets(office, "nxdomain_burst")[0]
    assert nx["src_ip"] == incident(office, "dga_nxdomain")["src_ip"] and nx["facts"]["distinct_names"] >= 15
    up = dets(office, "upload_volume")[0]
    assert up["src_ip"] == incident(office, "exfil_upload")["src_ip"]
    assert up["facts"]["known_orig_bytes"] >= 50_000_000 and up["facts"]["ratio"] > 10


def test_backup_to_internal_nas_is_not_an_upload_alert(office):
    nas = next(i for i in office["labels"]["incidents"] if i["label"] == "benign_backup")
    assert not [d for d in dets(office, "upload_volume") if d["src_ip"] == nas["src_ip"]]


def test_legacy_tls_detection(office):
    d = dets(office, "tls_legacy")[0]
    assert d["src_ip"] == incident(office, "legacy_tls")["src_ip"] and "TLSv10" in d["title"]


def test_detections_carry_coverage_and_evidence(office):
    for d in dets(office):
        if d["kind"] == "ml_anomaly":
            continue
        detail = casework.detection_detail(office["conn"], office["ws"], d["id"])
        assert detail["evidence"], d["title"]
        assert detail["coverage"], d["title"]


def test_refresh_is_idempotent(office):
    before = {d["id"]: d["revision"] for d in dets(office)}
    out = detect.refresh(office["conn"], office["ws"])
    assert out["created"] == 0 and out["updated"] == 0
    assert {d["id"]: d["revision"] for d in dets(office)} == before


def test_detector_status_reports_each_family(office):
    st = detect.detector_status(office["conn"], office["ws"])
    assert st["ml_anomaly"]["status"] == "scoring"
    assert {"beacon_periodicity", "dns_tunnel", "upload_volume"} <= set(st)


def test_shannon_entropy():
    assert rarity.shannon("aaaa") == 0
    assert round(rarity.shannon("ab"), 3) == 1.0
    assert rarity.shannon("mzxw6ytboi2dqnjqgezdgnbv") > 3.5


def test_feature_windows_published_for_every_bucket(office):
    lo, hi = analysis.data_range(office["conn"], office["ws"])
    buckets = {w["bucket_start_us"] for w in analysis.windows(office["conn"], office["ws"], lo, hi)}
    stored = {r[0] for r in office["conn"].execute(
        "SELECT DISTINCT bucket_start_us FROM feature_windows WHERE workspace_id = ?", (office["ws"],))}
    assert stored and stored <= buckets


def test_feature_vectors_have_every_feature(office):
    wins = features.load_windows(office["conn"], office["ws"], asset=incident(office, "port_scan")["src_ip"])
    assert wins and set(features.FEATURES) <= set(wins[0]["features"])
    peak = max(wins, key=lambda w: w["features"]["unique_dst_ports"])
    assert peak["features"]["unique_dst_ports"] >= 10 and peak["features"]["failed_frac"] > 0.5


def test_degraded_minutes_are_marked_on_windows(office):
    covs = {r[0] for r in office["conn"].execute(
        "SELECT DISTINCT coverage FROM feature_windows WHERE workspace_id = ?", (office["ws"],))}
    assert "degraded" in covs and "ok" in covs
