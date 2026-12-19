"""Backup, verify, restore, retention, status and metrics (plan C016/C017)."""

import json
import sqlite3

import pytest

from netsentinel import admin, store
from netsentinel.admin import BackupError


def test_backup_and_verify(office, tmp_path):
    man = admin.backup(office["conn"], tmp_path)
    assert man["sha256"] and man["row_counts"]["events"] == office["summary"]["accepted"]
    res = admin.verify(tmp_path / man["file"])
    assert res["ok"] and res["problems"] == []


def test_tampered_backup_fails_verification(office, tmp_path):
    man = admin.backup(office["conn"], tmp_path)
    path = tmp_path / man["file"]
    data = bytearray(path.read_bytes())
    data[-100] ^= 0xFF
    path.write_bytes(bytes(data))
    res = admin.verify(path)
    assert not res["ok"] and "checksum_mismatch" in res["problems"]
    with pytest.raises(BackupError, match="failed verification"):
        admin.restore(path, tmp_path / "restored.db")


def test_missing_manifest(office, tmp_path):
    man = admin.backup(office["conn"], tmp_path)
    (tmp_path / (man["file"] + ".manifest.json")).unlink()
    with pytest.raises(BackupError, match="manifest missing"):
        admin.verify(tmp_path / man["file"])


def test_missing_backup_file(tmp_path):
    with pytest.raises(BackupError, match="not found"):
        admin.verify(tmp_path / "nope.db")


def test_manifest_row_counts_must_match(office, tmp_path):
    man = admin.backup(office["conn"], tmp_path)
    mpath = tmp_path / (man["file"] + ".manifest.json")
    m = json.loads(mpath.read_text())
    m["row_counts"]["events"] += 1
    mpath.write_text(json.dumps(m))
    assert "row_counts_differ" in admin.verify(tmp_path / man["file"])["problems"]


def test_restore_keeps_previous_database(office, tmp_path):
    man = admin.backup(office["conn"], tmp_path / "b")
    target = tmp_path / "live.db"
    store.connect(target).close()
    out = admin.restore(tmp_path / "b" / man["file"], target)
    assert out["row_counts"]["events"] == man["row_counts"]["events"]
    assert (tmp_path / "live.db.pre-restore").exists()
    c = sqlite3.connect(target)
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == man["row_counts"]["events"]
    c.close()


def test_retention_dry_run_changes_nothing(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    before = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    out = admin.retention(c, ws, dry_run=True)
    assert out["dry_run"] and out["events"] == 0
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before


def test_retention_apply_purges_and_marks_evidence(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    c.execute("UPDATE workspaces SET retention_days = 0 WHERE id = ?", (ws,))
    dry = admin.retention(c, ws, dry_run=True)
    assert dry["events"] > 0 and dry["detections_affected"] > 0
    applied = admin.retention(c, ws, dry_run=False, actor="test")
    assert applied["events"] == dry["events"]
    states = {r[0] for r in c.execute("SELECT evidence_state FROM detections WHERE workspace_id = ?", (ws,))}
    assert states & {"purged", "partially_purged"}
    assert c.execute("SELECT COUNT(*) FROM audit_events WHERE action = 'retention.purge'").fetchone()[0] == 1


def test_status_counts(office):
    st = admin.status(office["conn"], office["ws"])
    assert st["counts"]["events"] == office["summary"]["accepted"]
    assert st["schema_version"] == store.SCHEMA_VERSION and st["counts"]["models"] >= 1
    assert 0 < st["quota_used"] < 1


def test_metrics_are_prometheus_text_without_addresses(office):
    text = admin.metrics(office["conn"])
    assert "# TYPE netsentinel_events_stored gauge" in text
    assert "netsentinel_active_models" in text
    assert "192.0.2." not in text and "10.20." not in text
    for line in text.splitlines():
        assert line.startswith("#") or " " in line
