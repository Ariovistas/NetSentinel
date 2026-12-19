import sqlite3

import pytest

from netsentinel import store


def tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def test_fresh_database_has_every_migration(conn):
    assert store.applied_migrations(conn) == [v for v, _, _ in store.MIGRATIONS]
    assert max(store.applied_migrations(conn)) == store.SCHEMA_VERSION
    for name in ("events", "batches", "feature_windows", "models", "investigations", "users", "sessions"):
        assert name in tables(conn)


def test_migrate_is_idempotent(conn):
    assert store.migrate(conn) == []
    assert store.migrate(conn) == []


def test_beta_database_upgrades_in_place(tmp_path):
    path = tmp_path / "beta.db"
    raw = sqlite3.connect(path, isolation_level=None)
    raw.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")
    for s in store._statements(store.BASE_DDL):
        raw.execute(s)
    raw.execute("INSERT INTO schema_migrations VALUES (1, 'beta', '2026-01-01T00:00:00Z')")
    raw.execute("INSERT INTO workspaces(id, name, policy_version, retain_names, created_at)"
                " VALUES ('w1', 'old', 'p', 1, '2026-01-01T00:00:00Z')")
    raw.close()
    conn = store.connect(path)
    assert store.applied_migrations(conn) == [1, 2]
    row = conn.execute("SELECT retention_days, clock, event_quota FROM workspaces WHERE id = 'w1'").fetchone()
    assert (row["retention_days"], row["clock"]) == (7, "data") and row["event_quota"] > 0
    conn.close()


def test_newer_schema_is_refused(tmp_path):
    path = tmp_path / "future.db"
    conn = store.connect(path)
    conn.execute("INSERT INTO schema_migrations VALUES (99, 'future', '2030-01-01T00:00:00Z')")
    conn.close()
    with pytest.raises(store.SchemaTooNew):
        store.connect(path)


def test_tx_rolls_back_on_error(conn, ws):
    with pytest.raises(RuntimeError), store.Tx(conn):
        conn.execute("UPDATE workspaces SET name = 'changed' WHERE id = ?", (ws["workspace_id"],))
        raise RuntimeError("boom")
    assert conn.execute("SELECT name FROM workspaces").fetchone()[0] == "test"


def test_file_database_uses_wal(tmp_path):
    conn = store.connect(tmp_path / "w.db")
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
