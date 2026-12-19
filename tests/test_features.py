"""Dirty-window feature worker: publish once, skip stale work, revise on late data (plan C009)."""

from netsentinel import features, ingest

from .conftest import FIXTURES


def load_lab(conn, ws):
    return ingest.import_directory(conn, ws["workspace_id"], FIXTURES / "lab", label="lab")


def test_worker_publishes_every_dirty_bucket_once(conn, ws):
    load_lab(conn, ws)
    first = features.run_worker(conn, ws["workspace_id"])
    assert first["buckets_published"] > 0 and first["dirty_remaining"] == 0
    again = features.run_worker(conn, ws["workspace_id"])
    assert again == {"buckets_published": 0, "stale_skips": 0, "dirty_remaining": 0}


def test_late_record_mid_run_is_left_dirty(conn, ws):
    load_lab(conn, ws)
    wid = ws["workspace_id"]
    hit = []

    def late(bucket):
        if not hit:
            hit.append(bucket)
            conn.execute("UPDATE window_dirty SET revision = revision + 1 WHERE workspace_id = ?"
                         " AND bucket_start_us = ?", (wid, bucket))

    out = features.run_worker(conn, wid, before_commit=late)
    assert out["stale_skips"] == 1 and out["dirty_remaining"] == 1
    follow = features.run_worker(conn, wid)
    assert follow["buckets_published"] == 1 and follow["dirty_remaining"] == 0


def test_max_buckets_limits_one_run(conn, ws):
    load_lab(conn, ws)
    out = features.run_worker(conn, ws["workspace_id"], max_buckets=3)
    assert out["buckets_published"] == 3 and out["dirty_remaining"] > 0


def test_windows_carry_version_coverage_and_finality(conn, ws):
    load_lab(conn, ws)
    features.run_worker(conn, ws["workspace_id"])
    wins = features.load_windows(conn, ws["workspace_id"])
    assert wins and all(w["feature_version"] == features.FEATURE_VERSION for w in wins)
    assert {w["coverage"] for w in wins} <= {"ok", "degraded", "unknown", "no_data"}
    last = max(w["bucket_start_us"] for w in wins)
    assert not any(w["final"] for w in wins if w["bucket_start_us"] == last)


def test_data_clock_tracks_newest_observation(conn, ws):
    assert features.data_clock(conn, ws["workspace_id"]) is None
    load_lab(conn, ws)
    assert features.data_clock(conn, ws["workspace_id"]) > 0


def test_worker_state_is_recorded(conn, ws):
    load_lab(conn, ws)
    features.run_worker(conn, ws["workspace_id"])
    features.run_worker(conn, ws["workspace_id"])
    row = conn.execute("SELECT runs, windows_published FROM worker_state WHERE workspace_id = ?",
                       (ws["workspace_id"],)).fetchone()
    assert row["runs"] == 2 and row["windows_published"] > 0
