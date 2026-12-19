import json

import pytest

from netsentinel import analysis, detect, ingest
from netsentinel.cli import run_golden_contract

from .conftest import FIXTURES

LINE = json.dumps({"ts": 1772445605.0, "uid": "C1", "id.orig_h": "192.0.2.10", "id.orig_p": 1,
                   "id.resp_h": "198.51.100.20", "id.resp_p": 443, "proto": "tcp", "orig_bytes": 1, "resp_bytes": 2})


def envelope(batch_id="b-1", epoch=None, records=None):
    return {"schema_version": "ns.batch.v1", "epoch": epoch or "11111111-1111-4111-8111-111111111111",
            "batch_id": batch_id, "records": records or [{"stream": "zeek.conn", "offset": 1, "data": LINE}]}


def count(conn):
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def test_golden_fixture_contract():
    failures = [(name, msg) for name, ok, msg in run_golden_contract() if not ok]
    assert failures == []


def test_same_batch_twice_returns_prior_receipt(conn, ws):
    sensor = ws["replay_sensor_id"]
    first = ingest.ingest_batch(conn, ws["workspace_id"], sensor, envelope())
    again = ingest.ingest_batch(conn, ws["workspace_id"], sensor, envelope())
    assert first["accepted"] == 1 and first["durable"] is True and not first["duplicate"]
    assert again["duplicate"] is True and again["accepted"] == 1
    assert count(conn) == 1


def test_changed_digest_under_same_batch_id_is_conflict(conn, ws):
    sensor = ws["replay_sensor_id"]
    ingest.ingest_batch(conn, ws["workspace_id"], sensor, envelope())
    changed = envelope(records=[{"stream": "zeek.conn", "offset": 2, "data": LINE}])
    with pytest.raises(ingest.BatchConflict):
        ingest.ingest_batch(conn, ws["workspace_id"], sensor, changed)
    assert count(conn) == 1


def test_same_offset_in_new_batch_is_duplicate_or_conflict(conn, ws):
    sensor, w = ws["replay_sensor_id"], ws["workspace_id"]
    ingest.ingest_batch(conn, w, sensor, envelope())
    dup = ingest.ingest_batch(conn, w, sensor, envelope(batch_id="b-2"))
    assert dup["accepted"] == 0 and dup["duplicate_records"] == 1
    other = LINE.replace('"orig_bytes": 1', '"orig_bytes": 99')
    clash = ingest.ingest_batch(conn, w, sensor, envelope(batch_id="b-3", records=[
        {"stream": "zeek.conn", "offset": 1, "data": other}]))
    assert clash["rejection_codes"] == {"transport_key_conflict": 1}
    assert count(conn) == 1


def test_structurally_invalid_envelope_commits_nothing(conn, ws):
    sensor, w = ws["replay_sensor_id"], ws["workspace_id"]
    bad = [
        envelope(records=[{"stream": "zeek.conn", "offset": -1, "data": LINE}]),
        envelope(records=[{"stream": "zeek.http", "offset": 1, "data": LINE}]),
        envelope(batch_id="bad id with spaces"),
        envelope(records=[{"stream": "zeek.conn", "offset": i, "data": LINE} for i in range(501)]),
        {**envelope(), "schema_version": "v0"},
    ]
    for env in bad:
        with pytest.raises(ingest.EnvelopeError):
            ingest.ingest_batch(conn, w, sensor, env)
    assert count(conn) == 0
    assert conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0] == 0


def test_hostile_lines_are_bounded(conn, ws):
    records = [
        {"stream": "zeek.conn", "offset": 1, "data": "{" * 5000},
        {"stream": "zeek.conn", "offset": 2, "data": "x" * (70 * 1024)},
        {"stream": "zeek.conn", "offset": 3, "data": "\udcff\udcfe"},
        {"stream": "zeek.conn", "offset": 4, "data": '{"ts": 1e400}'},
        {"stream": "zeek.conn", "offset": 5, "data": "[1, 2, 3]"},
    ]
    r = ingest.ingest_batch(conn, ws["workspace_id"], ws["replay_sensor_id"], envelope(records=records))
    assert r["accepted"] == 0 and r["rejected"] == 5
    assert set(r["rejection_codes"]) <= {"malformed_json", "line_too_long", "invalid_timestamp", "not_object",
                                         "too_deep"}


def test_import_rerun_creates_a_distinct_dataset(conn, ws):
    w = ws["workspace_id"]
    first = ingest.import_directory(conn, w, FIXTURES / "golden" / "part2")
    replay = ingest.import_directory(conn, w, FIXTURES / "golden" / "part2")
    rerun = ingest.import_directory(conn, w, FIXTURES / "golden" / "part2", rerun=True)
    assert first["accepted"] == 2 and replay["replay"] is True and rerun["replay"] is False
    assert rerun["import_id"] != first["import_id"]
    assert count(conn) == 4


def test_lab_fixture_detections_and_coverage(conn, ws):
    w = ws["workspace_id"]
    summary = ingest.import_directory(conn, w, FIXTURES / "lab")
    assert summary["rejected"] == 0
    detect.refresh(conn, w)
    again = detect.refresh(conn, w)
    assert again == {"candidates": again["candidates"], "created": 0, "updated": 0}  # idempotent
    kinds = sorted((d["kind"], d["src_ip"]) for d in
                   [dict(r) for r in conn.execute("SELECT kind, src_ip FROM detections")])
    assert ("baseline_anomaly", "192.0.2.23") in kinds
    assert kinds.count(("signature", "192.0.2.31")) == 2
    assert ("signature", "192.0.2.23") in kinds
    lo, hi = analysis.data_range(conn, w)
    wins = {x["bucket_start"][11:16]: x for x in analysis.windows(conn, w, lo, hi)}
    assert wins["18:30"]["coverage"] == "no_data" and wins["18:30"]["measured_zero"] is False
    assert wins["18:20"]["coverage"] == wins["18:21"]["coverage"] == "degraded"
    # anomaly scoring never flags a degraded minute
    anomalies = conn.execute("SELECT facts FROM detections WHERE kind = 'baseline_anomaly'").fetchall()
    assert all(json.loads(a["facts"])["window_start"][11:16] not in ("18:20", "18:21") for a in anomalies)


def test_measured_zero_is_distinct_from_no_data(conn, ws):
    w, sensor = ws["workspace_id"], ws["replay_sensor_id"]
    loss = [json.dumps({"ts": f"2026-03-02T10:0{m}:00Z", "ts_delta": 60.0, "percent_lost": 0.0}) for m in (1, 2)]
    recs = [{"stream": "zeek.conn", "offset": 1, "data": LINE}] + [
        {"stream": "zeek.capture_loss", "offset": i + 1, "data": line} for i, line in enumerate(loss)]
    ingest.ingest_batch(conn, w, sensor, envelope(records=recs))
    later = json.dumps({"ts": 1772445845.0, "uid": "C9", "id.orig_h": "192.0.2.10", "id.orig_p": 2,
                        "id.resp_h": "198.51.100.20", "id.resp_p": 443, "proto": "tcp"})
    ingest.ingest_batch(conn, w, sensor, envelope(batch_id="b-2", records=[
        {"stream": "zeek.conn", "offset": 2, "data": later}]))
    lo, hi = analysis.data_range(conn, w)
    wins = {x["bucket_start"][11:16]: x for x in analysis.windows(conn, w, lo, hi)}
    assert wins["10:01"]["conns"] == 0 and wins["10:01"]["measured_zero"] is True
    assert wins["10:02"]["coverage"] == "no_data" and wins["10:02"]["measured_zero"] is False
    assert wins["10:04"]["coverage"] == "unknown"
