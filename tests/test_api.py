import json

import pytest
from fastapi.testclient import TestClient

from netsentinel import workspace
from netsentinel.api import create_app

from .conftest import FIXTURES


def lines(path):
    return [ln for ln in path.read_text().splitlines() if ln.strip()]


def golden_batch(batch_id="g-1"):
    recs = []
    for name, stream in (("conn.log", "zeek.conn"), ("eve.json", "suricata.eve"), ("capture_loss.log", "zeek.capture_loss")):
        for i, ln in enumerate(lines(FIXTURES / "golden" / "part1" / name), 1):
            recs.append({"stream": stream, "offset": i, "data": ln})
    return {"schema_version": "ns.batch.v1", "epoch": "22222222-2222-4222-8222-222222222222",
            "batch_id": batch_id, "records": recs}


@pytest.fixture
def env(tmp_path):
    app = create_app(tmp_path / "ns.db")
    conn = app.state.conn
    a = workspace.create_workspace(conn, "A", retain_names=True)
    b = workspace.create_workspace(conn, "B")
    a["viewer"] = workspace.add_user_token(conn, a["workspace_id"], "viewer", "v")
    a["operator"] = workspace.add_user_token(conn, a["workspace_id"], "operator", "o")
    client = TestClient(app)
    h = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
    r = client.post("/v1/sensor/batches", json=golden_batch(), headers=h(a["sensor_token"]))
    assert r.status_code == 200, r.text
    return client, a, b, h


def test_batch_receipt_and_replay(env):
    client, a, _, h = env
    r = client.post("/v1/sensor/batches", json=golden_batch(), headers=h(a["sensor_token"]))
    body = r.json()
    assert body["duplicate"] is True and body["durable"] is True and body["accepted"] == 13
    changed = golden_batch()
    changed["records"] = changed["records"][:-1]
    r = client.post("/v1/sensor/batches", json=changed, headers=h(a["sensor_token"]))
    assert r.status_code == 409 and r.json()["code"] == "batch_digest_conflict"
    assert set(r.json()) == {"code", "message", "request_id", "retryable"}


def test_roles_and_credential_separation(env):
    client, a, _, h = env
    assert client.post("/v1/sensor/batches", json=golden_batch("x"), headers=h(a["admin_token"])).status_code == 403
    assert client.get("/v1/events", headers=h(a["sensor_token"])).status_code == 403
    assert client.get("/v1/events").status_code == 401
    det = client.get("/v1/detections", headers=h(a["viewer"])).json()["items"][0]
    r = client.post(f"/v1/detections/{det['id']}/reviews", headers=h(a["viewer"]),
                    json={"expected_version": 0, "disposition": "benign", "reason": "test"})
    assert r.status_code == 403
    r = client.post("/v1/exports", headers=h(a["operator"]), json={"redact": False})
    assert r.status_code == 403


def test_workspace_isolation(env):
    client, a, b, h = env
    ev = client.get("/v1/events", headers=h(a["admin_token"])).json()["items"][0]
    assert client.get("/v1/events", headers=h(b["admin_token"])).json()["items"] == []
    assert client.get(f"/v1/events/{ev['event_id']}", headers=h(b["admin_token"])).status_code == 404
    det = client.get("/v1/detections", headers=h(a["admin_token"])).json()["items"][0]
    assert client.get(f"/v1/detections/{det['id']}", headers=h(b["admin_token"])).status_code == 404


def test_review_versions_and_conflict(env):
    client, a, _, h = env
    det = client.get("/v1/detections", headers=h(a["operator"])).json()["items"][0]
    url = f"/v1/detections/{det['id']}/reviews"
    ok = client.post(url, headers=h(a["operator"]), json={"expected_version": 0, "disposition": "benign", "reason": "lab test"})
    assert ok.status_code == 200 and ok.json()["review_version"] == 1
    stale = client.post(url, headers=h(a["admin_token"]), json={"expected_version": 0, "disposition": "deferred", "reason": "x y z"})
    assert stale.status_code == 409 and stale.json()["latest"]["review_version"] == 1
    empty = {"expected_version": 1, "disposition": "benign", "reason": ""}
    assert client.post(url, headers=h(a["operator"]), json=empty).status_code == 400
    detail = client.get(f"/v1/detections/{det['id']}", headers=h(a["operator"])).json()
    assert [r["version"] for r in detail["reviews"]] == [1] and detail["status"] == "benign"


def test_redacted_export_and_csv_formula_escaping(env):
    client, a, _, h = env
    r = client.post("/v1/exports", headers=h(a["operator"]), json={"redact": True})
    assert r.status_code == 200
    exp = r.json()
    text = json.dumps(exp["content"])
    for secret in ("192.0.2.", "198.51.100.", "example.test", "hunter2"):
        assert secret not in text
    assert exp["manifest"]["content_digest"].startswith("sha256:")
    assert exp["manifest"]["detection_count"] == 2
    again = client.post("/v1/exports", headers=h(a["operator"]), json={"redact": True}).json()
    assert again["manifest"]["content_digest"] == exp["manifest"]["content_digest"]  # deterministic for a snapshot
    from netsentinel.casework import _csv_safe
    assert _csv_safe("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _csv_safe("ok") == "ok"
    csv = client.get(f"/v1/exports/{exp['manifest']['export_id']}?format=csv", headers=h(a["operator"]))
    assert csv.status_code == 200 and csv.text.startswith("detection_id,")


def test_cursor_pagination_is_stable_and_tamper_proof(env):
    client, a, _, h = env
    seen, cursor = [], None
    while True:
        q = "/v1/events?limit=4" + (f"&cursor={cursor}" if cursor else "")
        body = client.get(q, headers=h(a["admin_token"])).json()
        seen += [e["event_id"] for e in body["items"]]
        cursor = body["next_cursor"]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == 12
    bad = client.get("/v1/events?limit=4&cursor=abc.def", headers=h(a["admin_token"]))
    assert bad.status_code == 400 and bad.json()["code"] == "invalid_cursor"
    first = client.get("/v1/events?limit=4", headers=h(a["admin_token"])).json()["next_cursor"]
    other_filter = client.get(f"/v1/events?limit=4&kind=alert&cursor={first}", headers=h(a["admin_token"]))
    assert other_filter.status_code == 400


def test_query_bounds(env):
    client, a, _, h = env
    r = client.get("/v1/windows?frm=2026-03-01T00:00:00Z&to=2026-03-20T00:00:00Z", headers=h(a["admin_token"]))
    assert r.status_code == 400 and "seven days" in r.json()["message"]
    r = client.get("/v1/events?frm=yesterday", headers=h(a["admin_token"]))
    assert r.status_code == 400


def test_revoked_sensor_is_refused(env):
    client, a, _, h = env
    r = client.post(f"/v1/sensors/{a['replay_sensor_id']}/revoke", headers=h(a["admin_token"]))
    assert r.status_code == 200
    r = client.post("/v1/sensor/batches", json=golden_batch("after-revoke"), headers=h(a["sensor_token"]))
    assert r.status_code == 401


def test_overview_and_ui(env):
    client, a, _, h = env
    o = client.get("/v1/overview", headers=h(a["viewer"])).json()
    assert o["events_total"] == 13 and o["coverage_minutes"]["degraded"] == 1
    assert "snapshot_version" in o
    page = client.get("/")
    assert page.status_code == 200 and "NetSentinel" in page.text
    assert "Content-Security-Policy" in page.headers
