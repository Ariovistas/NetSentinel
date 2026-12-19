import hashlib
import json

import pytest

from netsentinel import store, workspace
from netsentinel.workspace import AuthError

FP = "sha256:" + hashlib.sha256(b"cfg").hexdigest()


def scope(conn, ws, mode="offline_import", **kw):
    return workspace.create_scope(conn, ws["workspace_id"], observation_domain=kw.pop("domain", "lab-b"), mode=mode,
                                  owner_attestation="I own this lab network.", actor="t", **kw)


def enrolled(conn, ws, mode="offline_import", **kw):
    sc = scope(conn, ws, mode, **kw)
    reg = workspace.register_sensor(conn, ws["workspace_id"], name="col-1", scope_id=sc["id"], actor="t")
    return reg, workspace.enroll_sensor(conn, reg["enrollment_code"], FP)


def test_workspace_creation_credentials(conn, ws):
    assert ws["admin_token"].startswith("nsa_") and ws["sensor_token"].startswith("nss_")
    p = workspace.resolve_token(conn, ws["admin_token"])
    assert p.role == "admin" and p.workspace_id == ws["workspace_id"]
    s = workspace.resolve_token(conn, ws["sensor_token"])
    assert s.role == "sensor" and s.sensor_id == ws["replay_sensor_id"]
    assert workspace.resolve_token(conn, "nsa_wrong") is None
    stored = [r[0] for r in conn.execute("SELECT token_hash FROM tokens")]
    assert ws["admin_token"] not in stored


def test_role_ordering():
    p = workspace.Principal("w", "operator", "x")
    assert p.at_least("viewer") and p.at_least("operator") and not p.at_least("admin")
    assert not workspace.Principal("w", "sensor", "s").at_least("viewer")


@pytest.mark.parametrize("kwargs, message", [
    ({"mode": "nope"}, "mode must be"),
    ({"domain": "x"}, "observation_domain"),
    ({"mode": "live"}, "at least one allowed interface"),
    ({"allowed_interfaces": ["eth0"]}, "only live scopes"),
    ({"valid_days": 0}, "valid_days"),
])
def test_scope_validation(conn, ws, kwargs, message):
    mode = kwargs.pop("mode", "offline_import")
    with pytest.raises(ValueError, match=message):
        scope(conn, ws, mode, **kwargs)


def test_attestation_is_required(conn, ws):
    with pytest.raises(ValueError, match="attestation"):
        workspace.create_scope(conn, ws["workspace_id"], observation_domain="lab-c", mode="synthetic",
                               owner_attestation="short", actor="t")


def test_enrollment_is_one_use(conn, ws):
    reg, out = enrolled(conn, ws)
    assert reg["enrollment_code"].startswith("nse_") and out["sensor_token"].startswith("nss_")
    assert workspace.resolve_token(conn, out["sensor_token"]).sensor_id == reg["sensor_id"]
    with pytest.raises(AuthError) as err:
        workspace.enroll_sensor(conn, reg["enrollment_code"], FP)
    assert err.value.code == "enrollment_refused"


def test_enrollment_rejects_bad_fingerprint_and_expired_code(conn, ws):
    sc = scope(conn, ws)
    reg = workspace.register_sensor(conn, ws["workspace_id"], name="col-2", scope_id=sc["id"], actor="t")
    with pytest.raises(AuthError, match="config_fingerprint"):
        workspace.enroll_sensor(conn, reg["enrollment_code"], "md5:abc")
    with store.Tx(conn):
        conn.execute("UPDATE enrollment_codes SET expires_at = '2000-01-01T00:00:00Z'")
    with pytest.raises(AuthError):
        workspace.enroll_sensor(conn, reg["enrollment_code"], FP)


def test_registered_sensor_is_disabled_until_enrolled(conn, ws):
    sc = scope(conn, ws)
    reg = workspace.register_sensor(conn, ws["workspace_id"], name="col-3", scope_id=sc["id"], actor="t")
    row = conn.execute("SELECT enabled, enrolled_at FROM sensors WHERE id = ?", (reg["sensor_id"],)).fetchone()
    assert row["enabled"] == 0 and row["enrolled_at"] is None


def test_register_sensor_validates_name_and_scope(conn, ws):
    sc = scope(conn, ws)
    with pytest.raises(ValueError):
        workspace.register_sensor(conn, ws["workspace_id"], name="bad name!", scope_id=sc["id"], actor="t")
    with pytest.raises(LookupError):
        workspace.register_sensor(conn, ws["workspace_id"], name="col-9", scope_id="missing", actor="t")


def test_capture_check_denies_synthetic_and_offline(conn, ws):
    out = workspace.capture_check(conn, ws["workspace_id"], ws["replay_sensor_id"], "eth0")
    assert out == {"allowed": False, "reason": "scope_mode_synthetic_never_allows_capture",
                   "sensor_id": ws["replay_sensor_id"]}
    _, s = enrolled(conn, ws)
    assert workspace.capture_check(conn, ws["workspace_id"], s["sensor_id"], "eth0")["reason"] == \
        "scope_mode_offline_import_never_allows_capture"


def test_capture_check_live_scope(conn, ws):
    _, s = enrolled(conn, ws, "live", allowed_interfaces=["eth1"])
    assert workspace.capture_check(conn, ws["workspace_id"], s["sensor_id"], "eth1")["allowed"] is True
    assert workspace.capture_check(conn, ws["workspace_id"], s["sensor_id"], "eth0")["reason"] == "interface_not_in_scope"
    with store.Tx(conn):
        conn.execute("UPDATE scopes SET valid_until = '2000-01-01T00:00:00Z' WHERE mode = 'live'")
    assert workspace.capture_check(conn, ws["workspace_id"], s["sensor_id"], "eth1")["reason"] == "scope_expired"


def test_capture_denials_are_audited(conn, ws):
    workspace.capture_check(conn, ws["workspace_id"], ws["replay_sensor_id"], "eth0")
    actions = [r[0] for r in conn.execute("SELECT action FROM audit_events")]
    assert "capture.denied" in actions


def test_revoked_sensor_loses_token_and_capture(conn, ws):
    _, s = enrolled(conn, ws, "live", allowed_interfaces=["eth1"])
    assert workspace.revoke_sensor(conn, ws["workspace_id"], s["sensor_id"], "t")
    assert workspace.resolve_token(conn, s["sensor_token"]) is None
    assert workspace.capture_check(conn, ws["workspace_id"], s["sensor_id"], "eth1")["reason"] == "sensor_revoked"
    assert not workspace.revoke_sensor(conn, ws["workspace_id"], "missing", "t")


def test_heartbeat_keeps_only_known_fields(conn, ws):
    _, s = enrolled(conn, ws)
    workspace.record_heartbeat(conn, ws["workspace_id"], s["sensor_id"],
                               {"spool_depth": 5, "status": "running", "evil": "x" * 9000, "lag_s": -1,
                                "records_read": True})
    hb = json.loads(conn.execute("SELECT heartbeat FROM sensors WHERE id = ?", (s["sensor_id"],)).fetchone()[0])
    assert hb == {"spool_depth": 5, "status": "running"}


def test_password_hashing_round_trip():
    stored = workspace.hash_password("correct horse battery")
    assert stored.startswith("scrypt$") and "correct" not in stored
    assert workspace.verify_password("correct horse battery", stored)
    assert not workspace.verify_password("wrong horse battery", stored)
    assert workspace.hash_password("same password!") != workspace.hash_password("same password!")


def test_create_user_rules(conn, ws):
    w = ws["workspace_id"]
    workspace.create_user(conn, w, "Analyst", "viewer", "long enough pass", actor="t")
    with pytest.raises(ValueError, match="taken"):
        workspace.create_user(conn, w, "analyst", "viewer", "long enough pass", actor="t")
    with pytest.raises(ValueError, match="at least"):
        workspace.create_user(conn, w, "bob", "viewer", "short", actor="t")
    with pytest.raises(ValueError, match="role"):
        workspace.create_user(conn, w, "carol", "root", "long enough pass", actor="t")
    with pytest.raises(ValueError, match="username"):
        workspace.create_user(conn, w, "a b", "viewer", "long enough pass", actor="t")


def test_login_session_and_logout(conn, ws):
    workspace.create_user(conn, ws["workspace_id"], "dana", "operator", "dana-test-passphrase", actor="t")
    out = workspace.login(conn, "DANA", "dana-test-passphrase")
    p = workspace.resolve_session(conn, out["session"])
    assert p.role == "operator" and p.via == "session" and p.csrf == out["csrf_token"]
    workspace.logout(conn, out["session"])
    assert workspace.resolve_session(conn, out["session"]) is None


def test_login_failures_are_throttled(conn, ws):
    workspace.create_user(conn, ws["workspace_id"], "erin", "viewer", "erin-test-passphrase", actor="t")
    for _ in range(workspace.LOGIN_MAX_FAILURES):
        with pytest.raises(AuthError) as err:
            workspace.login(conn, "erin", "nope")
        assert err.value.code == "invalid_credentials"
    with pytest.raises(AuthError) as err:
        workspace.login(conn, "erin", "erin-test-passphrase")
    assert err.value.code == "too_many_attempts" and err.value.retry_after > 0


def test_unknown_user_and_disabled_user_cannot_sign_in(conn, ws):
    with pytest.raises(AuthError):
        workspace.login(conn, "ghost", "whatever-password")
    u = workspace.create_user(conn, ws["workspace_id"], "fran", "viewer", "fran-test-passphrase", actor="t")
    with store.Tx(conn):
        conn.execute("UPDATE users SET disabled = 1 WHERE id = ?", (u["id"],))
    with pytest.raises(AuthError):
        workspace.login(conn, "fran", "fran-test-passphrase")


def test_expired_session_is_rejected(conn, ws):
    workspace.create_user(conn, ws["workspace_id"], "gus", "viewer", "gus-test-passphrase", actor="t")
    out = workspace.login(conn, "gus", "gus-test-passphrase")
    with store.Tx(conn):
        conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z'")
    assert workspace.resolve_session(conn, out["session"]) is None


def test_revoke_user_sessions(conn, ws):
    u = workspace.create_user(conn, ws["workspace_id"], "hal", "viewer", "hal-test-passphrase", actor="t")
    a = workspace.login(conn, "hal", "hal-test-passphrase")
    b = workspace.login(conn, "hal", "hal-test-passphrase")
    assert workspace.list_users(conn, ws["workspace_id"])[0]["active_sessions"] == 2
    assert workspace.revoke_user_sessions(conn, ws["workspace_id"], u["id"], "t") == 2
    assert workspace.resolve_session(conn, a["session"]) is None and workspace.resolve_session(conn, b["session"]) is None
    with pytest.raises(LookupError):
        workspace.revoke_user_sessions(conn, ws["workspace_id"], "missing", "t")


def test_sensor_row_lookup(conn, ws):
    assert workspace.sensor_row(conn, ws["workspace_id"], "offline_import")["id"] == ws["import_sensor_id"]
