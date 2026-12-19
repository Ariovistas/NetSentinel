"""Workspaces, authorization scopes, sensor enrollment, users, sessions and the audit trail.

Plan C001 (authorization and enrollment) and C017 (identity, minimization, retention).

* A scope records the observation domain, the owner attestation, the allowed interface IDs and a
  validity period. A synthetic scope never grants capture rights.
* A sensor is bound to exactly one workspace and one scope. It enrolls with a one-use, short-lived
  code and receives its own credential; the workspace is never taken from a batch.
* People sign in with a username and password (scrypt, per-user salt) and get a same-origin session
  cookie plus a CSRF token. Bearer tokens remain for automation and the CLI.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .store import Tx

POLICY_VERSION = "policy-2026.1"
NAMESPACE = uuid.UUID("6f1d3c2a-27a0-4e55-9b51-5c0270000027")

ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}
SCOPE_MODES = ("synthetic", "offline_import", "live")
ENROLLMENT_TTL = timedelta(minutes=15)
SESSION_TTL = timedelta(hours=8)
LOGIN_WINDOW_S = 300
LOGIN_MAX_FAILURES = 5
SCRYPT = {"n": 2**14, "r": 8, "p": 1}
MIN_PASSWORD = 12


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Principal:
    workspace_id: str
    role: str
    label: str
    sensor_id: str | None = None
    via: str = "token"  # "token" or "session"
    csrf: str | None = None
    user_id: str | None = None

    def at_least(self, role: str) -> bool:
        return self.role != "sensor" and ROLE_RANK[self.role] >= ROLE_RANK[role]


class AuthError(Exception):
    def __init__(self, code: str, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


def audit(conn: sqlite3.Connection, workspace_id: str, actor: str, action: str, target: str) -> None:
    """Append an audit record. Targets are IDs or short labels, never secrets or record content."""
    conn.execute(
        "INSERT INTO audit_events(workspace_id, actor, action, target, at) VALUES (?,?,?,?,?)",
        (workspace_id, actor[:64], action[:64], target[:128], now_iso()),
    )


# --------------------------------------------------------------------------- workspaces and scopes

def create_workspace(conn: sqlite3.Connection, name: str, *, retain_names: bool = False) -> dict:
    """Create a workspace with a synthetic-only scope, one replay sensor and one offline importer."""
    ws_id = str(uuid.uuid4())
    scope_id = str(uuid.uuid4())
    replay_id = str(uuid.uuid4())
    import_id = str(uuid.uuid4())
    admin_token = "nsa_" + secrets.token_urlsafe(24)
    sensor_token = "nss_" + secrets.token_urlsafe(24)
    at = now_iso()
    with Tx(conn):
        conn.execute(
            "INSERT INTO workspaces(id, name, policy_version, retain_names, created_at) VALUES (?,?,?,?,?)",
            (ws_id, name, POLICY_VERSION, int(retain_names), at),
        )
        conn.execute(
            "INSERT INTO scopes(id, workspace_id, observation_domain, mode, owner_attestation, approved_at)"
            " VALUES (?,?,?,?,?,?)",
            (scope_id, ws_id, "synthetic-lab", "synthetic",
             "Synthetic fixtures only; documentation address ranges; no live capture.", at),
        )
        conn.executemany(
            "INSERT INTO sensors(id, workspace_id, scope_id, name, kind, enrolled_at) VALUES (?,?,?,?,?,?)",
            [(replay_id, ws_id, scope_id, "replay-sensor-01", "replay", at),
             (import_id, ws_id, scope_id, "offline-import", "offline_import", at)],
        )
        conn.executemany(
            "INSERT INTO tokens(token_hash, workspace_id, role, sensor_id, label) VALUES (?,?,?,?,?)",
            [(hash_token(admin_token), ws_id, "admin", None, "local-admin"),
             (hash_token(sensor_token), ws_id, "sensor", replay_id, "replay-sensor-01")],
        )
        audit(conn, ws_id, "setup", "workspace.create", ws_id)
    return {"workspace_id": ws_id, "scope_id": scope_id, "replay_sensor_id": replay_id,
            "import_sensor_id": import_id, "admin_token": admin_token, "sensor_token": sensor_token}


def add_user_token(conn: sqlite3.Connection, workspace_id: str, role: str, label: str) -> str:
    if role not in ROLE_RANK:
        raise ValueError("unknown role")
    token = "nsu_" + secrets.token_urlsafe(24)
    with Tx(conn):
        conn.execute(
            "INSERT INTO tokens(token_hash, workspace_id, role, sensor_id, label) VALUES (?,?,?,?,?)",
            (hash_token(token), workspace_id, role, None, label),
        )
        audit(conn, workspace_id, "setup", "token.create", f"{role}:{label}")
    return token


def create_scope(conn: sqlite3.Connection, workspace_id: str, *, observation_domain: str, mode: str,
                 owner_attestation: str, allowed_interfaces: list[str] | None = None,
                 valid_days: int = 90, actor: str) -> dict:
    if mode not in SCOPE_MODES:
        raise ValueError(f"mode must be one of {', '.join(SCOPE_MODES)}")
    domain = (observation_domain or "").strip()
    attestation = (owner_attestation or "").strip()
    if not 3 <= len(domain) <= 64:
        raise ValueError("observation_domain must be 3 to 64 characters")
    if len(attestation) < 10:
        raise ValueError("an owner attestation of at least 10 characters is required")
    interfaces = sorted({str(i).strip() for i in (allowed_interfaces or []) if str(i).strip()})
    if mode == "live" and not interfaces:
        raise ValueError("a live scope must name at least one allowed interface")
    if mode != "live" and interfaces:
        raise ValueError("only live scopes take interfaces")
    if not 1 <= valid_days <= 366:
        raise ValueError("valid_days must be between 1 and 366")
    scope_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    with Tx(conn):
        conn.execute(
            """INSERT INTO scopes(id, workspace_id, observation_domain, mode, owner_attestation, approved_at,
               allowed_interfaces, valid_until) VALUES (?,?,?,?,?,?,?,?)""",
            (scope_id, workspace_id, domain, mode, attestation[:500], _iso(now), json.dumps(interfaces),
             _iso(now + timedelta(days=valid_days))),
        )
        audit(conn, workspace_id, actor, "scope.create", f"{mode}:{scope_id}")
    return get_scope(conn, workspace_id, scope_id)


def get_scope(conn: sqlite3.Connection, workspace_id: str, scope_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM scopes WHERE id = ? AND workspace_id = ?", (scope_id, workspace_id)).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "observation_domain": row["observation_domain"], "mode": row["mode"],
            "owner_attestation": row["owner_attestation"], "approved_at": row["approved_at"],
            "allowed_interfaces": json.loads(row["allowed_interfaces"]), "valid_until": row["valid_until"],
            "revision": row["revision"], "capture_allowed": row["mode"] == "live"}


def list_scopes(conn: sqlite3.Connection, workspace_id: str) -> list[dict]:
    ids = [r["id"] for r in conn.execute(
        "SELECT id FROM scopes WHERE workspace_id = ? ORDER BY approved_at", (workspace_id,))]
    return [get_scope(conn, workspace_id, i) for i in ids]


# --------------------------------------------------------------------------- sensors and enrollment

def register_sensor(conn: sqlite3.Connection, workspace_id: str, *, name: str, scope_id: str,
                    actor: str) -> dict:
    """Create a sensor bound to one scope and return a one-use, 15-minute enrollment code."""
    if get_scope(conn, workspace_id, scope_id) is None:
        raise LookupError("scope")
    name = (name or "").strip()
    if not 3 <= len(name) <= 64 or not all(c.isalnum() or c in "-_." for c in name):
        raise ValueError("sensor name must be 3-64 chars of letters, digits, '-', '_' or '.'")
    sensor_id = str(uuid.uuid4())
    code = "nse_" + secrets.token_urlsafe(18)
    expires = datetime.now(UTC) + ENROLLMENT_TTL
    with Tx(conn):
        conn.execute("INSERT INTO sensors(id, workspace_id, scope_id, name, kind, enabled) VALUES (?,?,?,?,?,0)",
                     (sensor_id, workspace_id, scope_id, name, "collector"))
        conn.execute("INSERT INTO enrollment_codes(code_hash, sensor_id, expires_at) VALUES (?,?,?)",
                     (hash_token(code), sensor_id, _iso(expires)))
        audit(conn, workspace_id, actor, "sensor.register", sensor_id)
    return {"sensor_id": sensor_id, "name": name, "scope_id": scope_id, "enrollment_code": code,
            "expires_at": _iso(expires)}


def enroll_sensor(conn: sqlite3.Connection, code: str, config_fingerprint: str) -> dict:
    """Exchange a one-use enrollment code for the sensor's own credential."""
    fingerprint = (config_fingerprint or "").strip()
    if not fingerprint.startswith("sha256:") or len(fingerprint) != 71:
        raise AuthError("invalid_fingerprint", "config_fingerprint must be sha256:<64 hex>")
    with Tx(conn):
        row = conn.execute(
            """SELECT e.code_hash, e.expires_at, e.used_at, s.id sensor_id, s.workspace_id, s.name
               FROM enrollment_codes e JOIN sensors s ON s.id = e.sensor_id WHERE e.code_hash = ?""",
            (hash_token(code or ""),)).fetchone()
        if row is None or row["used_at"] is not None or row["expires_at"] < now_iso():
            raise AuthError("enrollment_refused", "enrollment code is invalid, used or expired")
        token = "nss_" + secrets.token_urlsafe(24)
        at = now_iso()
        conn.execute("UPDATE enrollment_codes SET used_at = ? WHERE code_hash = ?", (at, row["code_hash"]))
        conn.execute("UPDATE sensors SET enabled = 1, enrolled_at = ?, config_fingerprint = ? WHERE id = ?",
                     (at, fingerprint, row["sensor_id"]))
        conn.execute("INSERT INTO tokens(token_hash, workspace_id, role, sensor_id, label) VALUES (?,?,?,?,?)",
                     (hash_token(token), row["workspace_id"], "sensor", row["sensor_id"], row["name"]))
        audit(conn, row["workspace_id"], row["name"], "sensor.enroll", row["sensor_id"])
    return {"sensor_id": row["sensor_id"], "sensor_token": token}


def capture_check(conn: sqlite3.Connection, workspace_id: str, sensor_id: str, interface: str) -> dict:
    """Decide whether a sensor may start live capture on an interface. Fails closed; denials are audited."""
    row = conn.execute(
        """SELECT s.enabled, s.name, c.mode, c.allowed_interfaces, c.valid_until FROM sensors s
           JOIN scopes c ON c.id = s.scope_id WHERE s.id = ? AND s.workspace_id = ?""",
        (sensor_id, workspace_id)).fetchone()
    interface = (interface or "")[:32]
    if row is None or not row["enabled"]:
        reason = "sensor_revoked"
    elif row["mode"] != "live":
        reason = f"scope_mode_{row['mode']}_never_allows_capture"
    elif row["valid_until"] and row["valid_until"] < now_iso():
        reason = "scope_expired"
    elif interface not in json.loads(row["allowed_interfaces"]):
        reason = "interface_not_in_scope"
    else:
        reason = None
    with Tx(conn):
        audit(conn, workspace_id, row["name"] if row else "unknown-sensor",
              "capture.allowed" if reason is None else "capture.denied",
              f"{sensor_id}:{reason or 'ok'}")
    return {"allowed": reason is None, "reason": reason or "scope_allows_interface", "sensor_id": sensor_id}


def record_heartbeat(conn: sqlite3.Connection, workspace_id: str, sensor_id: str, body: dict) -> dict:
    allowed = {"spool_depth", "spool_capacity", "lag_s", "status", "records_read", "gaps_reported",
               "collector_version"}
    clean = {}
    for key in allowed:
        value = body.get(key)
        if key in ("status", "collector_version"):
            if isinstance(value, str):
                clean[key] = value[:32]
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            clean[key] = value
    at = now_iso()
    with Tx(conn):
        conn.execute("UPDATE sensors SET heartbeat = ?, heartbeat_at = ?, last_seen = ? WHERE id = ?"
                     " AND workspace_id = ?", (json.dumps(clean, sort_keys=True), at, at, sensor_id, workspace_id))
    return {"sensor_id": sensor_id, "recorded_at": at, **clean}


def resolve_token(conn: sqlite3.Connection, token: str) -> Principal | None:
    row = conn.execute(
        "SELECT workspace_id, role, label, sensor_id FROM tokens WHERE token_hash = ?",
        (hash_token(token),),
    ).fetchone()
    if row is None:
        return None
    if row["role"] == "sensor":
        sensor = conn.execute("SELECT enabled FROM sensors WHERE id = ?", (row["sensor_id"],)).fetchone()
        if sensor is None or not sensor["enabled"]:
            return None
    return Principal(row["workspace_id"], row["role"], row["label"], row["sensor_id"])


def revoke_sensor(conn: sqlite3.Connection, workspace_id: str, sensor_id: str, actor: str) -> bool:
    with Tx(conn):
        cur = conn.execute(
            "UPDATE sensors SET enabled = 0 WHERE id = ? AND workspace_id = ?", (sensor_id, workspace_id)
        )
        if cur.rowcount:
            audit(conn, workspace_id, actor, "sensor.revoke", sensor_id)
    return bool(cur.rowcount)


def sensor_row(conn: sqlite3.Connection, workspace_id: str, kind: str) -> sqlite3.Row:
    return conn.execute(
        "SELECT * FROM sensors WHERE workspace_id = ? AND kind = ? ORDER BY name LIMIT 1",
        (workspace_id, kind),
    ).fetchone()


# --------------------------------------------------------------------------- users and sessions

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, maxmem=64 * 2**20, dklen=32, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, digest = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=64 * 2**20, dklen=32)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), digest)


def create_user(conn: sqlite3.Connection, workspace_id: str, username: str, role: str, password: str, *,
                actor: str) -> dict:
    username = (username or "").strip().lower()
    if not 3 <= len(username) <= 32 or not all(c.isalnum() or c in "-_." for c in username):
        raise ValueError("username must be 3-32 chars of letters, digits, '-', '_' or '.'")
    if role not in ROLE_RANK:
        raise ValueError("role must be admin, operator or viewer")
    if len(password or "") < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
    user_id = str(uuid.uuid4())
    with Tx(conn):
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ValueError("username is taken")
        conn.execute("INSERT INTO users(id, workspace_id, username, role, pw_hash, created_at) VALUES (?,?,?,?,?,?)",
                     (user_id, workspace_id, username, role, hash_password(password), now_iso()))
        audit(conn, workspace_id, actor, "user.create", f"{role}:{username}")
    return {"id": user_id, "username": username, "role": role}


def generate_password() -> str:
    return secrets.token_urlsafe(15)


def login(conn: sqlite3.Connection, username: str, password: str) -> dict:
    username = (username or "").strip().lower()[:32]
    now_s = time.time()
    with Tx(conn):
        conn.execute("DELETE FROM login_failures WHERE at_s < ?", (now_s - LOGIN_WINDOW_S,))
        failures = conn.execute(
            "SELECT COUNT(*) n, MIN(at_s) first FROM login_failures WHERE username = ?", (username,)).fetchone()
        if failures["n"] >= LOGIN_MAX_FAILURES:
            retry = int(failures["first"] + LOGIN_WINDOW_S - now_s) + 1
            raise AuthError("too_many_attempts", "too many failed sign-ins; try again later", retry_after=retry)
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = user is not None and not user["disabled"] and verify_password(password or "", user["pw_hash"])
        if not ok:
            if user is None:
                verify_password(password or "", hash_password("timing-equaliser"))
            conn.execute("INSERT INTO login_failures(username, at_s) VALUES (?,?)", (username, now_s))
            if user is not None:
                audit(conn, user["workspace_id"], username, "auth.login_failed", username)
    if not ok:
        raise AuthError("invalid_credentials", "username or password is wrong")
    session = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = datetime.now(UTC)
    with Tx(conn):
        conn.execute("DELETE FROM login_failures WHERE username = ?", (username,))
        conn.execute("INSERT INTO sessions(id_hash, user_id, csrf, created_at, expires_at) VALUES (?,?,?,?,?)",
                     (hash_token(session), user["id"], csrf, _iso(now), _iso(now + SESSION_TTL)))
        audit(conn, user["workspace_id"], username, "auth.login", user["id"])
    return {"session": session, "csrf_token": csrf, "username": username, "role": user["role"],
            "expires_at": _iso(now + SESSION_TTL)}


def resolve_session(conn: sqlite3.Connection, session: str) -> Principal | None:
    row = conn.execute(
        """SELECT s.csrf, s.expires_at, s.revoked, u.id user_id, u.workspace_id, u.role, u.username, u.disabled
           FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?""",
        (hash_token(session),)).fetchone()
    if row is None or row["revoked"] or row["disabled"] or row["expires_at"] < now_iso():
        return None
    return Principal(row["workspace_id"], row["role"], row["username"], via="session", csrf=row["csrf"],
                     user_id=row["user_id"])


def logout(conn: sqlite3.Connection, session: str) -> None:
    with Tx(conn):
        conn.execute("UPDATE sessions SET revoked = 1 WHERE id_hash = ?", (hash_token(session),))


def revoke_user_sessions(conn: sqlite3.Connection, workspace_id: str, user_id: str, actor: str) -> int:
    with Tx(conn):
        user = conn.execute("SELECT id FROM users WHERE id = ? AND workspace_id = ?", (user_id, workspace_id)).fetchone()
        if user is None:
            raise LookupError("user")
        cur = conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (user_id,))
        audit(conn, workspace_id, actor, "user.sessions_revoked", user_id)
    return cur.rowcount


def list_users(conn: sqlite3.Connection, workspace_id: str) -> list[dict]:
    return [{"id": r["id"], "username": r["username"], "role": r["role"], "disabled": bool(r["disabled"]),
             "created_at": r["created_at"],
             "active_sessions": conn.execute(
                 "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked = 0 AND expires_at > ?",
                 (r["id"], now_iso())).fetchone()[0]}
            for r in conn.execute("SELECT * FROM users WHERE workspace_id = ? ORDER BY username", (workspace_id,))]
