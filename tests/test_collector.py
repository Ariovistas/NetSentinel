"""File-tailing collector: enrollment, durable spool, idempotent batches, rotation and retries (plan C003/C004)."""

import random
import shutil

import pytest
from fastapi.testclient import TestClient

from netsentinel import collector, workspace
from netsentinel.api import create_app

from .conftest import FIXTURES

PART1 = FIXTURES / "golden" / "part1"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def server(tmp_path):
    app = create_app(tmp_path / "ns.db")
    conn = app.state.conn
    creds = workspace.create_workspace(conn, "lab", retain_names=True)
    reg = workspace.register_sensor(conn, creds["workspace_id"], name="edge-1", scope_id=creds["scope_id"],
                                    actor="test")
    return TestClient(app), conn, creds, reg


def make(tmp_path, client, **kw):
    logs = tmp_path / "logs"
    logs.mkdir(exist_ok=True)
    settings = collector.Settings(directory=logs, spool=tmp_path / "spool.db", server="http://testserver", **kw)
    clock = Clock()
    c = collector.Collector(settings, client=client, sleep=lambda s: None, rnd=random.Random(1), clock=clock)
    return c, logs, clock


def events(conn, ws):
    return conn.execute("SELECT COUNT(*) FROM events WHERE workspace_id = ?", (ws,)).fetchone()[0]


def test_enroll_then_ship_lines(server, tmp_path):
    client, conn, creds, reg = server
    c, logs, _ = make(tmp_path, client)
    out = c.enroll(reg["enrollment_code"])
    assert out["sensor_id"] == reg["sensor_id"] and c.token.startswith("nss_")
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    res = c.run_once()
    assert res["read"] > 0 and res["sent"] >= 1 and res["queued_batches"] == 0
    assert 0 < events(conn, creds["workspace_id"]) <= res["read"]
    assert c.spool.counter("batches_sent") == res["sent"]


def test_code_is_single_use(server, tmp_path):
    client, _, _, reg = server
    c, _, _ = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    (tmp_path / "x").mkdir()
    other, _, _ = make(tmp_path / "x", client)
    with pytest.raises(RuntimeError, match="enrollment failed"):
        other.enroll(reg["enrollment_code"])


def test_unenrolled_collector_refuses_to_send(server, tmp_path):
    client, *_ = server
    c, logs, _ = make(tmp_path, client)
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    c.scan()
    c.seal()
    with pytest.raises(RuntimeError, match="not enrolled"):
        c.send()


def test_partial_lines_wait_for_newline(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    first = (PART1 / "conn.log").read_text().splitlines()[0]
    (logs / "conn.log").write_text(first[:40])
    assert c.scan()["read"] == 0
    with open(logs / "conn.log", "a") as fh:
        fh.write(first[40:] + "\n")
    assert c.scan()["read"] == 1


def test_appends_are_read_once(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    lines = (PART1 / "conn.log").read_text().splitlines(keepends=True)
    (logs / "conn.log").write_text("".join(lines[:3]))
    assert c.scan()["read"] == 3
    with open(logs / "conn.log", "a") as fh:
        fh.write("".join(lines[3:5]))
    assert c.scan()["read"] == 2
    assert c.scan()["read"] == 0


def test_rotation_and_truncation_start_new_epochs(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    lines = (PART1 / "conn.log").read_text().splitlines(keepends=True)
    (logs / "conn.log").write_text("".join(lines[:4]))
    c.scan()
    (logs / "conn.log").write_text("".join(lines[:1]))  # truncated in place
    res = c.scan()
    assert res["truncated"] == 1 and res["read"] == 1
    (logs / "conn.log").rename(logs / "old.txt")
    (logs / "conn.log").write_text("".join(lines[1:3]))  # rotated: new inode
    res = c.scan()
    assert res["rotated"] == 1 and res["read"] == 2
    epochs = {r[0] for r in c.spool.conn.execute("SELECT DISTINCT epoch FROM pending")}
    assert len(epochs) == 3


def test_batches_respect_record_limit(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, client, max_records=2)
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    n = c.scan()["read"]
    assert c.seal() == -(-n // 2)


def test_retry_resends_same_batch_id_and_server_dedupes(server, tmp_path):
    client, conn, creds, reg = server
    c, logs, clock = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    c.scan()
    c.seal()
    body = c.spool.conn.execute("SELECT body FROM outbox").fetchone()[0]
    first = client.post("/v1/sensor/batches", content=body, headers={**c._auth(), "Content-Type": "application/json"})
    assert first.status_code == 200 and not first.json()["duplicate"]
    res = c.send()  # the "lost" response case: same batch again
    assert res["sent"] == 1 and res["duplicates"] == 1
    assert events(conn, creds["workspace_id"]) == first.json()["accepted"]


class Flaky:
    """A client that fails with a status a few times before delegating."""

    def __init__(self, inner, statuses):
        self.inner, self.statuses, self.calls = inner, list(statuses), 0

    def post(self, path, **kw):
        if path == "/v1/sensor/batches" and self.statuses:
            self.calls += 1
            status = self.statuses.pop(0)
            if status is None:
                raise ConnectionError("network down")

            class R:
                status_code = status

                @staticmethod
                def json():
                    return {"code": "test_failure"}
            return R()
        return self.inner.post(path, **kw)


def test_server_errors_back_off_then_succeed(server, tmp_path):
    client, _, _, reg = server
    flaky = Flaky(client, [503, None])
    c, logs, clock = make(tmp_path, flaky)
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    r1 = c.run_once()
    assert r1["sent"] == 0 and r1["retry_after"] is not None and c.status == "retrying"
    assert c.send()["sent"] == 0  # still waiting out the delay
    clock.t += 120
    assert c.send()["sent"] == 0  # network error, backs off again
    clock.t += 120
    assert c.send()["sent"] == 1
    assert c.spool.counter("send_failures") == 2


def test_client_errors_go_to_dead_letter(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, Flaky(client, [413]))
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    res = c.run_once()
    assert res["dead_lettered"] == 1 and res["queued_batches"] == 0
    hb = c.heartbeat()
    assert hb["gaps_reported"] == 1


@pytest.mark.parametrize("status", [408, 429, 500, 502])
def test_retryable_statuses_stay_queued(server, tmp_path, status):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, Flaky(client, [status]))
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    res = c.run_once()
    assert res["queued_batches"] == 1 and res["dead_lettered"] == 0


def test_backoff_is_capped_full_jitter(tmp_path):
    c, _, _ = make(tmp_path, None, base_delay=1.0, max_delay=8.0)
    for attempts in range(1, 12):
        d = c.backoff(attempts)
        assert 0 <= d <= min(8.0, 2 ** (attempts - 1))


def test_backpressure_stops_reading(server, tmp_path):
    client, _, _, reg = server
    c, logs, _ = make(tmp_path, client, capacity=5)
    c.enroll(reg["enrollment_code"])
    shutil.copy(PART1 / "conn.log", logs / "conn.log")
    first = c.scan()
    assert first["read"] == 4 and first["status"] == "backpressure"
    assert c.scan()["read"] == 0


def test_heartbeat_reaches_server(server, tmp_path):
    client, conn, _, reg = server
    c, _, _ = make(tmp_path, client)
    c.enroll(reg["enrollment_code"])
    hb = c.heartbeat()
    assert hb["ok"] and hb["collector_version"]
    row = conn.execute("SELECT heartbeat_at FROM sensors WHERE id = ?", (reg["sensor_id"],)).fetchone()
    assert row[0]


def test_config_fingerprint_shape(tmp_path):
    s = collector.Settings(directory=tmp_path, spool=tmp_path / "s.db", server="http://x")
    fp = collector.config_fingerprint(s)
    assert fp.startswith("sha256:") and len(fp) == 71
