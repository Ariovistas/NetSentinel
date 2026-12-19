"""HTTP API beyond the batch contract: sign-in, users, scopes, enrollment, imports, models and admin."""

import base64

import pytest
from fastapi.testclient import TestClient

from netsentinel import collector, workspace
from netsentinel.api import CSP, create_app

PASSWORD = "correct-horse-battery-staple"  # test-only value


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def app_env(tmp_path):
    app = create_app(tmp_path / "ns.db", backup_dir=tmp_path / "backups")
    conn = app.state.conn
    creds = workspace.create_workspace(conn, "lab", retain_names=True)
    ws = creds["workspace_id"]
    creds["operator"] = workspace.add_user_token(conn, ws, "operator", "op")
    creds["viewer"] = workspace.add_user_token(conn, ws, "viewer", "view")
    workspace.create_user(conn, ws, "alice", "admin", PASSWORD, actor="test")
    return TestClient(app), conn, creds


@pytest.fixture(scope="module")
def loaded(office, tmp_path_factory):
    """A server with the office scenario imported through the API and a promoted model."""
    root = tmp_path_factory.mktemp("api")
    app = create_app(root / "ns.db", backup_dir=root / "backups")
    creds = workspace.create_workspace(app.state.conn, "office", retain_names=True)
    client = TestClient(app)
    h = bearer(creds["admin_token"])
    files = [{"name": p.name, "content": p.read_text()} for p in sorted(office["data"].iterdir()) if p.is_file()]
    r = client.post("/v1/imports?wait=true", json={"label": "office", "files": files}, headers=h)
    assert r.status_code == 202, r.text
    assert client.post("/v1/pipeline/run", headers=h).status_code == 200
    model = client.post("/v1/models/train", headers=h).json()
    assert client.post(f"/v1/models/{model['id']}/promote", headers=h).status_code == 200
    return client, creds, h, model


# --------------------------------------------------------------------------- sign-in
def login(client, username="alice", password=PASSWORD):
    return client.post("/v1/auth/login", json={"username": username, "password": password})


def test_login_sets_httponly_cookie_and_returns_csrf(app_env):
    client, _, _ = app_env
    r = login(client)
    assert r.status_code == 200 and r.json()["role"] == "admin" and r.json()["csrf_token"]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/v1/me").json()["via"] == "session"


def test_cookie_writes_need_csrf(app_env):
    client, _, _ = app_env
    csrf = login(client).json()["csrf_token"]
    body = {"username": "bob", "role": "viewer"}
    r = client.post("/v1/users", json=body)
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    r = client.post("/v1/users", json=body, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json()["initial_password"]


def test_wrong_password_and_throttle(app_env):
    client, _, _ = app_env
    for _ in range(workspace.LOGIN_MAX_FAILURES):
        r = login(client, password="wrong-password")
        assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    r = login(client)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0 and r.json()["retryable"]


def test_unknown_user_looks_like_wrong_password(app_env):
    client, _, _ = app_env
    assert login(client, username="nobody").json()["code"] == "invalid_credentials"


def test_logout_ends_session(app_env):
    client, _, _ = app_env
    csrf = login(client).json()["csrf_token"]
    assert client.post("/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/v1/me").status_code == 401


def test_revoke_sessions(app_env):
    client, conn, creds = app_env
    login(client)
    users = TestClient(client.app).get("/v1/users", headers=bearer(creds["admin_token"])).json()["items"]
    alice = next(u for u in users if u["username"] == "alice")
    assert alice["active_sessions"] == 1
    r = TestClient(client.app).post(f"/v1/users/{alice['id']}/revoke-sessions", headers=bearer(creds["admin_token"]))
    assert r.status_code == 200
    assert client.get("/v1/me").status_code == 401


@pytest.mark.parametrize("path", ["/v1/users", "/v1/audit", "/v1/admin/status", "/v1/admin/backups"])
def test_admin_routes_refuse_operators(app_env, path):
    client, _, creds = app_env
    r = client.get(path, headers=bearer(creds["operator"]))
    assert r.status_code == 403 and r.json()["code"] == "forbidden"


def test_sensor_token_cannot_read_user_routes(app_env):
    client, _, creds = app_env
    assert client.get("/v1/overview", headers=bearer(creds["sensor_token"])).status_code in (401, 403)


def test_bad_auth_header(app_env):
    client, _, _ = app_env
    r = client.get("/v1/me", headers={"Authorization": "Basic abc"})
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"


# --------------------------------------------------------------------------- scopes and sensors
def test_scope_and_sensor_enrollment_end_to_end(app_env, tmp_path):
    client, _, creds = app_env
    h = bearer(creds["admin_token"])
    scope = client.post("/v1/scopes", json={"observation_domain": "lab-net", "mode": "live",
                                            "owner_attestation": "I own this lab network.",
                                            "allowed_interfaces": ["eth1"], "valid_days": 30}, headers=h)
    assert scope.status_code == 200, scope.text
    reg = client.post("/v1/sensors", json={"name": "edge-2", "scope_id": scope.json()["id"]}, headers=h).json()
    assert reg["enrollment_code"].startswith("nse_")
    sensors = {s["name"]: s for s in client.get("/v1/sensors", headers=h).json()["items"]}
    assert sensors["edge-2"]["health"] == "AWAITING_ENROLLMENT"
    c = collector.Collector(collector.Settings(directory=tmp_path, spool=tmp_path / "s.db",
                                               server="http://testserver"), client=client)
    assert c.enroll(reg["enrollment_code"])["scope_mode"] == "live"
    ok = client.get("/v1/sensor/capture-check?interface=eth1", headers=bearer(c.token)).json()
    bad = client.get("/v1/sensor/capture-check?interface=wlan0", headers=bearer(c.token)).json()
    assert ok["allowed"] and not bad["allowed"] and bad["reason"] == "interface_not_in_scope"
    assert client.post(f"/v1/sensors/{reg['sensor_id']}/revoke", headers=h).status_code == 200
    gone = client.get("/v1/sensor/capture-check?interface=eth1", headers=bearer(c.token))
    assert gone.status_code == 401


def test_scope_validation_messages(app_env):
    client, _, creds = app_env
    r = client.post("/v1/scopes", json={"observation_domain": "lab", "mode": "live", "owner_attestation": "short"},
                    headers=bearer(creds["admin_token"]))
    assert r.status_code == 400 and "attestation" in r.json()["message"]


def test_enroll_rejects_bad_fingerprint(app_env):
    client, conn, creds = app_env
    reg = workspace.register_sensor(conn, creds["workspace_id"], name="edge-3", scope_id=creds["scope_id"],
                                    actor="t")
    r = client.post("/v1/sensors/enroll", json={"code": reg["enrollment_code"], "config_fingerprint": "md5:x"})
    assert r.status_code == 400 and r.json()["code"] == "invalid_fingerprint"


def test_heartbeat_ignores_unknown_fields(app_env):
    client, conn, creds = app_env
    r = client.post("/v1/sensor/heartbeat", json={"spool_depth": 3, "evil": "x" * 10},
                    headers=bearer(creds["sensor_token"]))
    assert r.status_code == 200


# --------------------------------------------------------------------------- imports
GOLDEN_CONN = '{"ts":1767225600.0,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":50000,' \
              '"id.resp_h":"192.0.2.10","id.resp_p":443,"proto":"tcp","conn_state":"SF"}\n'


def test_import_inline_and_replay(app_env):
    client, _, creds = app_env
    h = bearer(creds["operator"])
    body = {"label": "one", "files": [{"name": "conn.log", "content": GOLDEN_CONN}]}
    first = client.post("/v1/imports?wait=true", json=body, headers=h).json()
    assert first["accepted"] == 1
    again = client.post("/v1/imports?wait=true", json=body, headers=h).json()
    assert again["replay"] is True
    jobs = client.get("/v1/imports", headers=h).json()["items"]
    assert jobs and jobs[0]["status"] == "complete"


def test_import_base64_and_validation(app_env):
    client, _, creds = app_env
    h = bearer(creds["operator"])
    b64 = base64.b64encode(GOLDEN_CONN.encode()).decode()
    ok = client.post("/v1/imports?wait=true", json={"files": [{"name": "conn.log", "content_b64": b64}]}, headers=h)
    assert ok.status_code == 202 and ok.json()["accepted"] == 1
    both = client.post("/v1/imports", json={"files": [{"name": "conn.log", "content": "x", "content_b64": b64}]},
                       headers=h)
    assert both.status_code == 400
    junk = client.post("/v1/imports", json={"files": [{"name": "notes.txt", "content": "x"}]}, headers=h)
    assert junk.status_code == 400 and junk.json()["code"] == "no_supported_files"
    bad = client.post("/v1/imports", json={"files": [{"name": "conn.log", "content_b64": "%%%"}]}, headers=h)
    assert bad.status_code == 400


def test_viewer_cannot_import(app_env):
    client, _, creds = app_env
    r = client.post("/v1/imports", json={"files": [{"name": "conn.log", "content": GOLDEN_CONN}]},
                    headers=bearer(creds["viewer"]))
    assert r.status_code == 403


def test_cancel_finished_import_conflicts(app_env):
    client, _, creds = app_env
    h = bearer(creds["operator"])
    client.post("/v1/imports?wait=true", json={"files": [{"name": "conn.log", "content": GOLDEN_CONN}]}, headers=h)
    job = client.get("/v1/imports", headers=h).json()["items"][0]
    r = client.post(f"/v1/imports/{job['import_id']}/cancel", headers=h)
    assert r.status_code == 409 and r.json()["code"] == "not_running"
    assert client.post("/v1/imports/missing/cancel", headers=h).status_code == 404


# --------------------------------------------------------------------------- loaded workspace
def test_overview_summarises_everything(loaded):
    client, _, h, _ = loaded
    ov = client.get("/v1/overview", headers=h).json()
    assert ov["events_total"] > 10_000 and ov["detections"]["total"] > 10
    assert ov["coverage_minutes"]["ok"] > 100 and ov["detector_status"]["ml_anomaly"]["status"] == "scoring"


def test_detections_filters(loaded):
    client, _, h, _ = loaded
    beacons = client.get("/v1/detections?kind=beacon_periodicity", headers=h).json()["items"]
    assert beacons and all(d["kind"] == "beacon_periodicity" for d in beacons)
    ip = beacons[0]["src_ip"]
    by_ip = client.get(f"/v1/detections?ip={ip}", headers=h).json()["items"]
    assert all(ip in (d["src_ip"], d["dst_ip"]) for d in by_ip)
    graph = client.get(f"/v1/detections/{beacons[0]['id']}/graph", headers=h).json()
    assert graph["nodes"] and graph["edges"]


def test_assets_and_topology(loaded):
    client, _, h, _ = loaded
    assets = client.get("/v1/assets", headers=h).json()["items"]
    assert assets
    one = client.get(f"/v1/assets/{assets[0]['address']}", headers=h).json()
    assert one["address"] == assets[0]["address"]
    topo = client.get("/v1/topology", headers=h).json()
    assert topo["nodes"] and topo["edges"]


def test_windows_and_features(loaded):
    client, _, h, _ = loaded
    assert client.get("/v1/windows", headers=h).json()["items"]
    feats = client.get("/v1/features", headers=h).json()["items"]
    assert feats and "features" in feats[0]


def test_models_listing_and_detail(loaded):
    client, _, h, model = loaded
    listing = client.get("/v1/models", headers=h).json()
    assert listing["active"] == model["id"]
    detail = client.get(f"/v1/models/{model['id']}", headers=h).json()
    assert detail["drift"]["status"] in ("stable", "drift", "insufficient_recent_data")
    again = client.post(f"/v1/models/{model['id']}/promote", headers=h)
    assert again.status_code == 409 and again.json()["code"] == "model_error"


def test_investigation_api_with_version_conflict(loaded):
    client, _, h, _ = loaded
    det = client.get("/v1/detections?kind=upload_volume", headers=h).json()["items"][0]
    inv = client.post("/v1/investigations", json={"title": "Upload from finance", "detection_ids": [det["id"]]},
                      headers=h).json()
    inv = client.post(f"/v1/investigations/{inv['id']}/notes", json={"body": "Checking with the owner."},
                      headers=h).json()
    ok = client.post(f"/v1/investigations/{inv['id']}/status", json={"status": "closed",
                                                                     "expected_version": inv["version"]}, headers=h)
    assert ok.status_code == 200
    stale = client.post(f"/v1/investigations/{inv['id']}/status", json={"status": "open",
                                                                        "expected_version": inv["version"]}, headers=h)
    assert stale.status_code == 409 and stale.json()["latest_version"] == inv["version"] + 1


def test_unredacted_export_needs_admin(loaded):
    client, creds, h, _ = loaded
    op = workspace.add_user_token(client.app.state.conn, creds["workspace_id"], "operator", "op2")
    r = client.post("/v1/exports", json={"redact": False}, headers=bearer(op))
    assert r.status_code == 403
    exp = client.post("/v1/exports", json={"redact": True}, headers=bearer(op)).json()
    csv = client.get(f"/v1/exports/{exp['manifest']['export_id']}?format=csv", headers=bearer(op))
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")


def test_admin_status_backup_retention_audit(loaded):
    client, _, h, _ = loaded
    st = client.get("/v1/admin/status", headers=h).json()
    assert st["counts"]["events"] > 0
    man = client.post("/v1/admin/backups", headers=h).json()
    assert man["sha256"]
    listed = client.get("/v1/admin/backups", headers=h).json()["items"]
    assert listed and listed[-1]["ok"]
    dry = client.post("/v1/admin/retention", json={"dry_run": True}, headers=h).json()
    assert dry["dry_run"] is True
    actions = {a["action"] for a in client.get("/v1/audit", headers=h).json()["items"]}
    assert {"admin.backup", "model.promote"} <= actions


def test_metrics_endpoint(loaded):
    client, _, h, _ = loaded
    r = client.get("/metrics", headers=h)
    assert r.status_code == 200 and "netsentinel_events_stored" in r.text
    assert client.get("/metrics").status_code == 401


def test_pipeline_state(loaded):
    client, _, h, _ = loaded
    st = client.get("/v1/pipeline", headers=h).json()
    assert st["mode"] == "inline" and st["worker"]["runs"] >= 1


# --------------------------------------------------------------------------- UI, probes and errors
def test_index_and_static_headers(app_env):
    client, _, _ = app_env
    r = client.get("/")
    assert r.status_code == 200 and r.headers["content-security-policy"] == CSP
    assert "<script" in r.text and "inline" not in r.headers["content-security-policy"]
    js = client.get("/static/app.js")
    assert js.headers["content-type"].startswith("text/javascript")
    assert js.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("name", ["../api.py", "index.html", "app.js.map", "%2e%2e%2fapi.py"])
def test_static_allowlist(app_env, name):
    client, _, _ = app_env
    assert client.get(f"/static/{name}").status_code == 404


def test_probes(app_env):
    client, _, _ = app_env
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/readyz").json()["status"] == "ready"


def test_unknown_route_uses_error_envelope(app_env):
    client, _, _ = app_env
    r = client.get("/v1/does-not-exist")
    assert r.status_code == 404 and r.json()["code"] == "not_found" and r.json()["request_id"]


def test_validation_error_envelope(app_env):
    client, _, creds = app_env
    r = client.post("/v1/investigations", json={"detection_ids": []}, headers=bearer(creds["operator"]))
    assert r.status_code == 422 and r.json()["code"] == "validation_failed" and "title" in r.json()["message"]


def test_payload_too_large(app_env):
    client, _, creds = app_env
    r = client.post("/v1/sensor/batches", content=b"x" * (4 * 1024 * 1024 + 10),
                    headers={**bearer(creds["sensor_token"]), "Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["code"] == "payload_too_large"


def test_responses_have_request_id_and_no_store(app_env):
    client, _, creds = app_env
    r = client.get("/v1/me", headers=bearer(creds["viewer"]))
    assert r.headers["x-request-id"] and r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
