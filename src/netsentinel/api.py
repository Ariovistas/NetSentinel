"""HTTP API and the investigation console (plan C001-C018 API surface).

* Two ways to authenticate: a bearer token (sensors, scripts, the local operator link) or a browser session
  cookie from ``/v1/auth/login``. Session requests that change state must echo the CSRF token in
  ``X-CSRF-Token``; bearer requests need no CSRF token because browsers never attach them on their own.
* Sensor credentials may only post batches, heartbeats and capture checks. Roles: viewer < operator < admin.
* The workspace always comes from the credential, never from the request.
* Errors use one envelope: ``{code, message, request_id, retryable}``. Raw record content is never echoed.
* Analytical responses carry coverage context and a snapshot version.
* The feature/rule/model pipeline runs inline (tests), in a debounced background thread (``serve``) or not
  at all, chosen with ``worker=``.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import Cookie, Depends, FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, admin, analysis, casework, detect, features, ingest, models, pipeline, store, workspace
from .workspace import AuthError, Principal, resolve_session, resolve_token, revoke_sensor

STATIC = Path(__file__).parent / "static"
MAX_BODY = 4 * 1024 * 1024
MAX_IMPORT_BODY = 48 * 1024 * 1024
SESSION_COOKIE = "ns_session"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, retryable: bool = False, extra: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.retryable, self.extra = status, code, message, retryable, extra


class ReviewIn(BaseModel):
    expected_version: int = Field(ge=0)
    disposition: str
    reason: str = Field(max_length=500)


class ExportIn(BaseModel):
    detection_ids: list[str] | None = Field(default=None, max_length=500)
    redact: bool = True


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class UserIn(BaseModel):
    username: str = Field(max_length=32)
    role: str
    password: str | None = Field(default=None, max_length=256)


class ScopeIn(BaseModel):
    observation_domain: str = Field(max_length=120)
    mode: str
    owner_attestation: str = Field(max_length=300)
    allowed_interfaces: list[str] = Field(default_factory=list, max_length=16)
    valid_days: int = Field(default=90, ge=1, le=365)


class SensorIn(BaseModel):
    name: str = Field(max_length=64)
    scope_id: str


class EnrollIn(BaseModel):
    code: str = Field(max_length=128)
    config_fingerprint: str = Field(max_length=80)


class ImportFile(BaseModel):
    name: str = Field(max_length=128)
    content: str | None = None
    content_b64: str | None = None


class ImportIn(BaseModel):
    label: str = Field(default="upload", max_length=64)
    files: list[ImportFile] = Field(min_length=1, max_length=16)
    rerun: bool = False


class InvestigationIn(BaseModel):
    title: str = Field(max_length=120)
    detection_ids: list[str] = Field(default_factory=list, max_length=200)


class InvItemIn(BaseModel):
    detection_id: str


class NoteIn(BaseModel):
    body: str = Field(max_length=2000)


class InvStatusIn(BaseModel):
    status: str
    expected_version: int = Field(ge=1)


class DisableIn(BaseModel):
    reason: str = Field(default="disabled by operator", max_length=120)


class RetentionIn(BaseModel):
    dry_run: bool = True


def _parse_time(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ApiError(400, "invalid_time", "times must be ISO 8601 with a zone, e.g. 2026-03-09T18:00:00Z") from None
    if dt.tzinfo is None:
        raise ApiError(400, "invalid_time", "times must include a zone")
    return int(dt.astimezone(UTC).timestamp()) * 1_000_000 + dt.microsecond


class Pipeline:
    """Runs features -> rules -> model scoring, either inline or in a debounced background thread."""

    def __init__(self, conn, lock: threading.RLock, mode: str, debounce: float = 1.0):
        self.conn, self.lock, self.mode, self.debounce = conn, lock, mode, debounce
        self.pending: set[str] = set()
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.last: dict = {}
        self.thread = None
        if mode == "thread":
            self.thread = threading.Thread(target=self._loop, name="ns-pipeline", daemon=True)
            self.thread.start()

    def run_now(self, ws: str) -> dict:
        with self.lock:
            try:
                self.last = pipeline.run(self.conn, ws)
            except Exception as err:  # keep serving; surface the error in status
                with store.Tx(self.conn):
                    self.conn.execute("UPDATE worker_state SET last_error = ? WHERE workspace_id = ?",
                                      (f"{type(err).__name__}: {str(err)[:160]}", ws))
                raise
        return self.last

    def notify(self, ws: str) -> None:
        if self.mode == "inline":
            self.run_now(ws)
        elif self.mode == "thread":
            self.pending.add(ws)
            self.wake.set()

    def _loop(self) -> None:
        while not self.stop.is_set():
            self.wake.wait(timeout=5)
            if self.stop.is_set():
                return
            time.sleep(self.debounce)
            self.wake.clear()
            for ws in list(self.pending):
                self.pending.discard(ws)
                try:
                    self.run_now(ws)
                except Exception:  # noqa: S112 - recorded in worker_state, retried on the next batch
                    continue

    def close(self) -> None:
        self.stop.set()
        self.wake.set()


def create_app(db_path: str | Path, *, worker: str = "inline", backup_dir: str | Path | None = None,
               import_mode: str = "thread") -> FastAPI:
    if worker not in ("inline", "thread", "off"):
        raise ValueError("worker must be inline, thread or off")
    app = FastAPI(title="NetSentinel", version=__version__,
                  description="Passive, coverage-aware network observability over synthetic or authorized "
                              "telemetry. No packet capture in this release.")
    conn = store.connect(db_path)
    lock = threading.RLock()
    secret = secrets.token_bytes(32)
    runner = Pipeline(conn, lock, worker)
    backups = Path(backup_dir) if backup_dir else Path(str(db_path)).resolve().parent / "backups"
    app.state.conn = conn
    app.state.pipeline = runner
    app.state.db_path = str(db_path)

    @app.middleware("http")
    async def request_id_mw(request: Request, call_next):
        request.state.request_id = uuid.uuid4().hex[:16]
        length = request.headers.get("content-length")
        limit = MAX_IMPORT_BODY if request.url.path == "/v1/imports" else MAX_BODY
        if length and length.isdigit() and int(length) > limit:
            return _error(request, ApiError(413, "payload_too_large", "request body is too large"))
        response = await call_next(request)
        response.headers["X-Request-Id"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def _error(request: Request, err: ApiError) -> JSONResponse:
        body = {"code": err.code, "message": err.message, "request_id": getattr(request.state, "request_id", None),
                "retryable": err.retryable}
        if err.extra:
            body.update(err.extra)
        headers = {}
        if err.extra and "retry_after" in err.extra:
            headers["Retry-After"] = str(err.extra["retry_after"])
        return JSONResponse(body, status_code=err.status, headers=headers)

    @app.exception_handler(ApiError)
    async def api_error(request: Request, err: ApiError):
        return _error(request, err)

    @app.exception_handler(casework.NotFound)
    async def not_found(request: Request, err: casework.NotFound):
        return _error(request, ApiError(404, "not_found", "no such item in this workspace (or it expired)"))

    @app.exception_handler(LookupError)
    async def lookup(request: Request, err: LookupError):
        return _error(request, ApiError(404, "not_found", "no such item in this workspace"))

    @app.exception_handler(casework.BadCursor)
    async def bad_cursor(request: Request, err: casework.BadCursor):
        return _error(request, ApiError(400, "invalid_cursor", "cursor is invalid, expired or for other filters"))

    @app.exception_handler(models.ModelError)
    async def model_error(request: Request, err: models.ModelError):
        return _error(request, ApiError(409, "model_error", str(err)[:200]))

    @app.exception_handler(AuthError)
    async def auth_error(request: Request, err: AuthError):
        status = {"too_many_attempts": 429, "invalid_credentials": 401}.get(err.code, 400)
        extra = {"retry_after": err.retry_after} if err.retry_after else None
        return _error(request, ApiError(status, err.code, str(err), retryable=status == 429, extra=extra))

    @app.exception_handler(ValueError)
    async def bad_value(request: Request, err: ValueError):
        return _error(request, ApiError(400, "invalid_request", str(err)[:200]))

    @app.exception_handler(RequestValidationError)
    async def validation(request: Request, err: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e.get("loc", [])) for e in err.errors()})[:10]
        return _error(request, ApiError(422, "validation_failed", "request failed validation: " + ", ".join(fields)))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, err: StarletteHTTPException):
        codes = {404: "not_found", 405: "method_not_allowed"}
        return _error(request, ApiError(err.status_code, codes.get(err.status_code, "http_error"), str(err.detail)))

    # ------------------------------------------------------------------ auth dependencies
    def principal(request: Request, authorization: str | None = Header(default=None),
                  x_csrf_token: str | None = Header(default=None),
                  ns_session: str | None = Cookie(default=None)) -> Principal:
        if authorization:
            if not authorization.startswith("Bearer "):
                raise ApiError(401, "unauthenticated", "use a Bearer token")
            with lock:
                p = resolve_token(conn, authorization[7:].strip())
            if p is None:
                raise ApiError(401, "unauthenticated", "token is invalid or revoked")
            return p
        if ns_session:
            with lock:
                p = resolve_session(conn, ns_session)
            if p is None:
                raise ApiError(401, "unauthenticated", "session expired or signed out")
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                if not x_csrf_token or not secrets.compare_digest(x_csrf_token, p.csrf or ""):
                    raise ApiError(403, "csrf_failed", "missing or wrong X-CSRF-Token header")
            return p
        raise ApiError(401, "unauthenticated", "sign in or send a bearer token")

    def sensor(p: Principal = Depends(principal)) -> Principal:
        if p.role != "sensor":
            raise ApiError(403, "forbidden", "only sensor credentials can use this endpoint")
        return p

    def user(p: Principal = Depends(principal)) -> Principal:
        if p.role == "sensor":
            raise ApiError(403, "forbidden", "sensor credentials can only submit batches and heartbeats")
        return p

    def operator(p: Principal = Depends(user)) -> Principal:
        if not p.at_least("operator"):
            raise ApiError(403, "forbidden", "operator role required")
        return p

    def admin_p(p: Principal = Depends(user)) -> Principal:
        if not p.at_least("admin"):
            raise ApiError(403, "forbidden", "admin role required")
        return p

    def rng(p: Principal, frm: str | None, to: str | None) -> tuple[int, int] | None:
        return analysis.clamp_range(conn, p.workspace_id, _parse_time(frm), _parse_time(to))

    # ------------------------------------------------------------------ sessions and users
    @app.post("/v1/auth/login")
    def login(body: LoginIn, response: Response):
        with lock:
            result = workspace.login(conn, body.username.strip().lower(), body.password)
        response.set_cookie(SESSION_COOKIE, result["session"], httponly=True, samesite="strict", path="/",
                            max_age=int(workspace.SESSION_TTL.total_seconds()))
        return {k: result[k] for k in ("username", "role", "csrf_token", "expires_at")}

    @app.post("/v1/auth/logout")
    def logout(response: Response, p: Principal = Depends(user), ns_session: str | None = Cookie(default=None)):
        if ns_session:
            with lock:
                workspace.logout(conn, ns_session)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"signed_out": True}

    @app.get("/v1/users")
    def get_users(p: Principal = Depends(admin_p)):
        with lock:
            return {"items": workspace.list_users(conn, p.workspace_id)}

    @app.post("/v1/users")
    def post_user(body: UserIn, p: Principal = Depends(admin_p)):
        password = body.password or workspace.generate_password()
        with lock:
            created = workspace.create_user(conn, p.workspace_id, body.username, body.role, password, actor=p.label)
        if not body.password:
            created["initial_password"] = password  # shown once; only the scrypt hash is stored
        return created

    @app.post("/v1/users/{user_id}/revoke-sessions")
    def revoke_sessions(user_id: str, p: Principal = Depends(admin_p)):
        with lock:
            return {"revoked": workspace.revoke_user_sessions(conn, p.workspace_id, user_id, p.label)}

    # ------------------------------------------------------------------ scopes and sensors
    @app.get("/v1/scopes")
    def get_scopes(p: Principal = Depends(user)):
        with lock:
            return {"items": workspace.list_scopes(conn, p.workspace_id)}

    @app.post("/v1/scopes")
    def post_scope(body: ScopeIn, p: Principal = Depends(admin_p)):
        with lock:
            return workspace.create_scope(conn, p.workspace_id, observation_domain=body.observation_domain,
                                          mode=body.mode, owner_attestation=body.owner_attestation,
                                          allowed_interfaces=body.allowed_interfaces, valid_days=body.valid_days,
                                          actor=p.label)

    @app.post("/v1/sensors")
    def post_sensor(body: SensorIn, p: Principal = Depends(admin_p)):
        with lock:
            return workspace.register_sensor(conn, p.workspace_id, name=body.name, scope_id=body.scope_id,
                                             actor=p.label)

    @app.post("/v1/sensors/enroll")
    def enroll(body: EnrollIn):
        with lock:
            result = workspace.enroll_sensor(conn, body.code.strip(), body.config_fingerprint)
            row = conn.execute("SELECT c.mode FROM sensors s JOIN scopes c ON c.id = s.scope_id WHERE s.id = ?",
                               (result["sensor_id"],)).fetchone()
        return {**result, "scope_mode": row["mode"] if row else None}

    @app.post("/v1/sensors/{sensor_id}/revoke")
    def revoke(sensor_id: str, p: Principal = Depends(admin_p)):
        with lock:
            if not revoke_sensor(conn, p.workspace_id, sensor_id, p.label):
                raise casework.NotFound(sensor_id)
        return {"sensor_id": sensor_id, "enabled": False}

    @app.get("/v1/sensors")
    def get_sensors(p: Principal = Depends(user)):
        with lock:
            rows = conn.execute(
                """SELECT s.id, s.name, s.kind, s.enabled, s.last_seen, s.enrolled_at, s.heartbeat,
                     s.heartbeat_at, c.mode, c.observation_domain,
                     (SELECT COUNT(*) FROM events e WHERE e.sensor_id = s.id) events,
                     (SELECT COALESCE(SUM(rejected_count), 0) FROM batches b WHERE b.sensor_id = s.id) rejected,
                     (SELECT COUNT(*) FROM batches b WHERE b.sensor_id = s.id) batches
                   FROM sensors s JOIN scopes c ON c.id = s.scope_id WHERE s.workspace_id = ? ORDER BY s.name""",
                (p.workspace_id,)).fetchall()
        items = []
        for r in rows:
            item = dict(r)
            item["enabled"] = bool(item["enabled"])
            item["heartbeat"] = json.loads(item["heartbeat"]) if item["heartbeat"] else None
            item["live_capture_allowed"] = item["mode"] == "live"
            if not item["enabled"]:
                item["health"] = "STOPPED" if item["enrolled_at"] else "AWAITING_ENROLLMENT"
            elif item["heartbeat"] and item["heartbeat"].get("status") == "backpressure":
                item["health"] = "DEGRADED"
            else:
                item["health"] = "READY" if item["events"] or item["heartbeat"] else "IDLE"
            items.append(item)
        return {"items": items}

    @app.post("/v1/sensor/batches")
    def post_batch(envelope: dict[str, Any], p: Principal = Depends(sensor)):
        with lock:
            try:
                receipt = ingest.ingest_batch(conn, p.workspace_id, p.sensor_id, envelope)
            except ingest.EnvelopeError as err:
                status = 413 if err.code == "batch_too_large" else 400
                raise ApiError(status, err.code, str(err)) from None
            except ingest.BatchConflict:
                raise ApiError(409, "batch_digest_conflict",
                               "this batch_id was already committed with different content") from None
            except ingest.CapacityError as err:
                raise ApiError(507, "workspace_quota_exceeded", str(err), retryable=True) from None
        if not receipt["duplicate"] and receipt["accepted"]:
            runner.notify(p.workspace_id)
        receipt.pop("unknown_fields", None)
        return receipt

    @app.post("/v1/sensor/heartbeat")
    def heartbeat(body: dict[str, Any], p: Principal = Depends(sensor)):
        with lock:
            return workspace.record_heartbeat(conn, p.workspace_id, p.sensor_id, body)

    @app.get("/v1/sensor/capture-check")
    def capture_check(interface: str, p: Principal = Depends(sensor)):
        with lock:
            return workspace.capture_check(conn, p.workspace_id, p.sensor_id, interface)

    # ------------------------------------------------------------------ imports
    def _import_job(row) -> dict:
        return {"import_id": row["id"], "label": row["label"], "status": row["status"],
                "files": json.loads(row["files"]), "summary": json.loads(row["summary"]),
                "cancel_requested": bool(row["cancel_requested"]), "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    @app.get("/v1/imports")
    def get_imports(p: Principal = Depends(user)):
        with lock:
            rows = conn.execute("SELECT * FROM import_jobs WHERE workspace_id = ? ORDER BY created_at",
                                (p.workspace_id,)).fetchall()
        return {"items": [_import_job(r) for r in rows]}

    @app.get("/v1/imports/{import_id}")
    def get_import(import_id: str, p: Principal = Depends(user)):
        with lock:
            row = conn.execute("SELECT * FROM import_jobs WHERE workspace_id = ? AND id = ?",
                               (p.workspace_id, import_id)).fetchone()
        if row is None:
            raise casework.NotFound(import_id)
        return _import_job(row)

    @app.post("/v1/imports", status_code=202)
    def post_import(body: ImportIn, wait: bool = False, p: Principal = Depends(operator)):
        files = []
        for f in body.files:
            if (f.content is None) == (f.content_b64 is None):
                raise ApiError(400, "invalid_request", "each file needs exactly one of content or content_b64")
            try:
                data = f.content.encode() if f.content is not None else base64.b64decode(f.content_b64, validate=True)
            except ValueError:
                raise ApiError(400, "invalid_request", "content_b64 is not valid base64") from None
            files.append((Path(f.name).name, data))
        try:
            plan = ingest.plan_import(p.workspace_id, files, rerun=body.rerun)
        except ValueError as err:
            raise ApiError(400, "no_supported_files", str(err)) from None
        if not plan["files"]:
            raise ApiError(400, "no_supported_files", "no file name matched conn/dns/ssl/capture_loss logs or eve.json")
        job_id = plan["epoch"]
        with lock:
            sensor_id = workspace.sensor_row(conn, p.workspace_id, "offline_import")["id"]
            with store.Tx(conn):
                conn.execute(
                    """INSERT INTO import_jobs(id, workspace_id, sensor_id, label, manifest_hash, status, files,
                       summary, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING""",
                    (job_id, p.workspace_id, sensor_id, body.label[:64], plan["manifest_hash"], "queued",
                     json.dumps([m[0] for m in plan["manifest"]]), "{}", workspace.now_iso(), workspace.now_iso()))

        def work() -> dict:
            own = str(db_path) != ":memory:"
            job_conn = store.connect(db_path) if own else conn

            def cancelled(epoch: str) -> bool:
                row = job_conn.execute("SELECT cancel_requested FROM import_jobs WHERE id = ?", (epoch,)).fetchone()
                return bool(row and row[0])

            try:
                if own:
                    result = ingest.import_files(job_conn, p.workspace_id, files, label=body.label,
                                                 rerun=body.rerun, actor=p.label, cancel_check=cancelled)
                else:
                    with lock:
                        result = ingest.import_files(conn, p.workspace_id, files, label=body.label,
                                                     rerun=body.rerun, actor=p.label, cancel_check=cancelled)
            except Exception as err:
                with store.Tx(job_conn):
                    job_conn.execute("UPDATE import_jobs SET status = 'failed', summary = ? WHERE id = ?",
                                     (json.dumps({"error": type(err).__name__}), job_id))
                raise
            finally:
                if own:
                    job_conn.close()
            if not result.get("replay"):
                runner.notify(p.workspace_id)
            return result

        if wait or import_mode == "inline":
            return work()
        threading.Thread(target=work, name=f"ns-import-{job_id[:8]}", daemon=True).start()
        return {"import_id": job_id, "status": "queued", "files": [m[0] for m in plan["manifest"]],
                "skipped_files": plan["skipped"]}

    @app.post("/v1/imports/{import_id}/cancel")
    def cancel_import(import_id: str, p: Principal = Depends(operator)):
        with lock, store.Tx(conn):
            row = conn.execute("SELECT status FROM import_jobs WHERE workspace_id = ? AND id = ?",
                               (p.workspace_id, import_id)).fetchone()
            if row is None:
                raise casework.NotFound(import_id)
            if row["status"] not in ("queued", "running"):
                raise ApiError(409, "not_running", f"import is already {row['status']}")
            conn.execute("UPDATE import_jobs SET cancel_requested = 1 WHERE id = ?", (import_id,))
            workspace.audit(conn, p.workspace_id, p.label, "import.cancel_requested", import_id)
        return {"import_id": import_id, "cancel_requested": True}

    # ------------------------------------------------------------------ read
    @app.get("/v1/me")
    def me(p: Principal = Depends(user)):
        with lock:
            ws = conn.execute("SELECT name, retain_names, policy_version, retention_days, clock FROM workspaces"
                              " WHERE id = ?", (p.workspace_id,)).fetchone()
        return {"workspace": ws["name"], "role": p.role, "label": p.label, "via": p.via,
                "policy_version": ws["policy_version"], "retain_names": bool(ws["retain_names"]),
                "retention_days": ws["retention_days"], "clock": ws["clock"], "version": __version__}

    @app.get("/v1/overview")
    def overview(p: Principal = Depends(user)):
        ws = p.workspace_id
        with lock:
            r = analysis.data_range(conn, ws)
            wins = analysis.windows(conn, ws, *r) if r else []
            counts = {row["source_kind"]: row["n"] for row in conn.execute(
                "SELECT source_kind, COUNT(*) n FROM events WHERE workspace_id = ? GROUP BY source_kind", (ws,))}
            dets = casework.list_detections(conn, ws)
            imports = conn.execute("SELECT COUNT(*) n FROM import_jobs WHERE workspace_id = ?", (ws,)).fetchone()["n"]
            diags = [dict(d) for d in conn.execute(
                "SELECT source_kind, field_name, count FROM schema_diagnostics WHERE workspace_id = ?"
                " ORDER BY source_kind, field_name", (ws,))]
            snap = analysis.snapshot_version(conn, ws)
            status = detect.detector_status(conn, ws)
            invs = casework.list_investigations(conn, ws)
        cov: dict[str, int] = {}
        for w in wins:
            cov[w["coverage"]] = cov.get(w["coverage"], 0) + 1
        by_kind: dict[str, int] = {}
        by_sev: dict[str, int] = {}
        for d in dets:
            by_kind[d["kind"]] = by_kind.get(d["kind"], 0) + 1
            by_sev[d["severity"]] = by_sev.get(d["severity"], 0) + 1
        return {
            "range": None if not r else {"from": wins[0]["bucket_start"], "to": analysis._iso_min(r[1])},
            "events_by_source": counts, "events_total": sum(counts.values()), "imports": imports,
            "connections": sum(w["conns"] for w in wins), "alerts": sum(w["alerts"] for w in wins),
            "detections": {"total": len(dets), "open": sum(1 for d in dets if d["status"] == "open"),
                           "by_kind": by_kind, "by_severity": by_sev},
            "investigations": {"open": sum(1 for i in invs if i["status"] == "open"), "total": len(invs)},
            "detector_status": status, "coverage_minutes": cov, "windows": wins, "schema_diagnostics": diags,
            "snapshot_version": snap,
        }

    @app.get("/v1/events")
    def events(frm: str | None = None, to: str | None = None, kind: str | None = None, ip: str | None = None,
               app_proto: str | None = None, limit: int = casework.DEFAULT_LIMIT, cursor: str | None = None,
               p: Principal = Depends(user)):
        with lock:
            return casework.search_events(conn, p.workspace_id, secret, lo=_parse_time(frm), hi=_parse_time(to),
                                          kind=kind, ip=ip, app_proto=app_proto, limit=limit, cursor=cursor)

    @app.get("/v1/events/{event_id}")
    def event(event_id: str, p: Principal = Depends(user)):
        with lock:
            return casework.get_event(conn, p.workspace_id, event_id)

    @app.get("/v1/windows")
    def get_windows(frm: str | None = None, to: str | None = None, p: Principal = Depends(user)):
        with lock:
            r = rng(p, frm, to)
            return {"items": analysis.windows(conn, p.workspace_id, *r) if r else [],
                    "snapshot_version": analysis.snapshot_version(conn, p.workspace_id),
                    "accounting_source": "zeek.conn, attributed to flow start minute"}

    @app.get("/v1/features")
    def get_features(asset: str | None = None, frm: str | None = None, to: str | None = None, limit: int = 1440,
                     p: Principal = Depends(user)):
        limit = max(1, min(limit, 5000))
        with lock:
            items = features.load_windows(conn, p.workspace_id, asset=asset, lo=_parse_time(frm), hi=_parse_time(to))
        return {"feature_version": features.FEATURE_VERSION, "features": features.FEATURES,
                "items": items[-limit:], "truncated": len(items) > limit}

    @app.get("/v1/assets")
    def get_assets(frm: str | None = None, to: str | None = None, p: Principal = Depends(user)):
        with lock:
            r = rng(p, frm, to)
            return {"items": analysis.assets(conn, p.workspace_id, *r) if r else [],
                    "snapshot_version": analysis.snapshot_version(conn, p.workspace_id)}

    @app.get("/v1/assets/{address}")
    def get_asset(address: str, p: Principal = Depends(user)):
        with lock:
            return casework.asset_detail(conn, p.workspace_id, address)

    @app.get("/v1/topology")
    def get_topology(frm: str | None = None, to: str | None = None, p: Principal = Depends(user)):
        with lock:
            r = rng(p, frm, to)
            body = analysis.topology(conn, p.workspace_id, *r) if r else {"nodes": [], "edges": []}
            if r:
                cov = analysis.coverage_map(conn, p.workspace_id, *r)
                body["coverage_minutes"] = {s: sum(1 for v in cov.values() if v["coverage"] == s)
                                            for s in analysis.COVERAGE_RANK}
            body["snapshot_version"] = analysis.snapshot_version(conn, p.workspace_id)
            return body

    @app.get("/v1/detections")
    def get_detections(status: str | None = None, kind: str | None = None, severity: str | None = None,
                       ip: str | None = None, q: str | None = None, p: Principal = Depends(user)):
        with lock:
            items = casework.list_detections(conn, p.workspace_id, status)
            snap = analysis.snapshot_version(conn, p.workspace_id)
        if kind:
            items = [d for d in items if d["kind"] == kind]
        if severity:
            items = [d for d in items if d["severity"] == severity]
        if ip:
            items = [d for d in items if ip in (d["src_ip"], d["dst_ip"])]
        if q:
            needle = q.lower()[:64]
            items = [d for d in items if needle in d["title"].lower()]
        return {"items": items, "snapshot_version": snap}

    @app.get("/v1/detections/{det_id}")
    def get_detection(det_id: str, p: Principal = Depends(user)):
        with lock:
            return casework.detection_detail(conn, p.workspace_id, det_id)

    @app.get("/v1/detections/{det_id}/graph")
    def get_graph(det_id: str, p: Principal = Depends(user)):
        with lock:
            return casework.evidence_graph(conn, p.workspace_id, det_id)

    @app.post("/v1/detections/{det_id}/reviews")
    def post_review(det_id: str, body: ReviewIn, p: Principal = Depends(operator)):
        with lock:
            try:
                return casework.add_review(conn, p.workspace_id, det_id, expected_version=body.expected_version,
                                           disposition=body.disposition, reason=body.reason, actor=p.label)
            except casework.ReviewConflict as err:
                raise ApiError(409, "review_conflict", "the detection was reviewed since you loaded it",
                               extra={"latest": err.latest}) from None

    # ------------------------------------------------------------------ investigations
    @app.get("/v1/investigations")
    def get_investigations(p: Principal = Depends(user)):
        with lock:
            return {"items": casework.list_investigations(conn, p.workspace_id)}

    @app.post("/v1/investigations")
    def post_investigation(body: InvestigationIn, p: Principal = Depends(operator)):
        with lock:
            return casework.create_investigation(conn, p.workspace_id, title=body.title,
                                                 detection_ids=body.detection_ids, actor=p.label)

    @app.get("/v1/investigations/{inv_id}")
    def get_investigation(inv_id: str, p: Principal = Depends(user)):
        with lock:
            return casework.get_investigation(conn, p.workspace_id, inv_id)

    @app.post("/v1/investigations/{inv_id}/detections")
    def post_inv_item(inv_id: str, body: InvItemIn, p: Principal = Depends(operator)):
        with lock:
            return casework.add_to_investigation(conn, p.workspace_id, inv_id, body.detection_id, actor=p.label)

    @app.post("/v1/investigations/{inv_id}/notes")
    def post_inv_note(inv_id: str, body: NoteIn, p: Principal = Depends(operator)):
        with lock:
            return casework.add_note(conn, p.workspace_id, inv_id, body=body.body, actor=p.label)

    @app.post("/v1/investigations/{inv_id}/status")
    def post_inv_status(inv_id: str, body: InvStatusIn, p: Principal = Depends(operator)):
        with lock:
            try:
                return casework.set_investigation_status(conn, p.workspace_id, inv_id, status=body.status,
                                                         expected_version=body.expected_version, actor=p.label)
            except casework.VersionConflict as err:
                raise ApiError(409, "version_conflict", "the investigation changed since you loaded it",
                               extra={"latest_version": err.latest}) from None

    # ------------------------------------------------------------------ pipeline and models
    @app.get("/v1/pipeline")
    def get_pipeline(p: Principal = Depends(user)):
        with lock:
            state = admin.status(conn, p.workspace_id)["worker"]
            return {"mode": runner.mode, "worker": state, "detectors": detect.detector_status(conn, p.workspace_id),
                    "last_run": runner.last}

    @app.post("/v1/pipeline/run")
    def post_pipeline(p: Principal = Depends(operator)):
        return runner.run_now(p.workspace_id)

    @app.get("/v1/models")
    def get_models(p: Principal = Depends(user)):
        with lock:
            return {"items": models.list_models(conn, p.workspace_id),
                    "active": models.active_model(conn, p.workspace_id)}

    @app.get("/v1/models/{model_id}")
    def get_model(model_id: str, p: Principal = Depends(user)):
        with lock:
            return models.get_model(conn, p.workspace_id, model_id)

    @app.post("/v1/models/train")
    def post_train(seed: int = 27, p: Principal = Depends(admin_p)):
        with lock:
            return models.train(conn, p.workspace_id, seed=seed, actor=p.label)

    @app.post("/v1/models/rollback")
    def post_rollback(p: Principal = Depends(admin_p)):
        with lock:
            out = models.rollback(conn, p.workspace_id, actor=p.label)
        if runner.mode != "off":
            runner.run_now(p.workspace_id)
        return out

    @app.post("/v1/models/{model_id}/promote")
    def post_promote(model_id: str, p: Principal = Depends(admin_p)):
        with lock:
            out = models.promote(conn, p.workspace_id, model_id, actor=p.label)
        if runner.mode != "off":
            runner.run_now(p.workspace_id)
        return out

    @app.post("/v1/models/{model_id}/disable")
    def post_disable(model_id: str, body: DisableIn, p: Principal = Depends(admin_p)):
        with lock:
            return models.disable(conn, p.workspace_id, model_id, reason=body.reason, actor=p.label)

    # ------------------------------------------------------------------ exports
    @app.post("/v1/exports")
    def post_export(body: ExportIn, p: Principal = Depends(operator)):
        if not body.redact and not p.at_least("admin"):
            raise ApiError(403, "forbidden", "only admins can create unredacted exports")
        with lock:
            return casework.create_export(conn, p.workspace_id, detection_ids=body.detection_ids,
                                          redact=body.redact, actor=p.label)

    @app.get("/v1/exports/{export_id}")
    def get_export(export_id: str, format: str = "json", p: Principal = Depends(operator)):
        with lock:
            exp = casework.get_export(conn, p.workspace_id, export_id)
        if format == "csv":
            return PlainTextResponse(casework.export_csv(exp), media_type="text/csv")
        return exp

    # ------------------------------------------------------------------ admin
    @app.get("/v1/audit")
    def get_audit(limit: int = 200, p: Principal = Depends(admin_p)):
        limit = max(1, min(limit, 1000))
        with lock:
            rows = conn.execute("SELECT actor, action, target, at FROM audit_events WHERE workspace_id = ?"
                                " ORDER BY rowid DESC LIMIT ?", (p.workspace_id, limit)).fetchall()
        return {"items": [dict(r) for r in rows]}

    @app.get("/v1/admin/status")
    def get_status(p: Principal = Depends(admin_p)):
        with lock:
            return admin.status(conn, p.workspace_id)

    @app.post("/v1/admin/backups")
    def post_backup(p: Principal = Depends(admin_p)):
        with lock:
            manifest = admin.backup(conn, backups)
            with store.Tx(conn):
                workspace.audit(conn, p.workspace_id, p.label, "admin.backup", manifest["file"])
        return manifest

    @app.get("/v1/admin/backups")
    def get_backups(p: Principal = Depends(admin_p)):
        files = sorted(backups.glob("netsentinel-*.db")) if backups.is_dir() else []
        return {"items": [admin.verify(f) for f in files[-20:]]}

    @app.post("/v1/admin/retention")
    def post_retention(body: RetentionIn, p: Principal = Depends(admin_p)):
        with lock:
            return admin.retention(conn, p.workspace_id, dry_run=body.dry_run, actor=p.label)

    @app.get("/metrics", include_in_schema=False)
    def get_metrics(p: Principal = Depends(user)):
        with lock:
            return PlainTextResponse(admin.metrics(conn), media_type="text/plain; version=0.0.4")

    # ------------------------------------------------------------------ UI and probes
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html", headers={"Content-Security-Policy": CSP})

    @app.get("/static/{name}", include_in_schema=False)
    def static(name: str):
        allowed = {"app.js": "text/javascript", "styles.css": "text/css", "favicon.svg": "image/svg+xml"}
        if name not in allowed:
            raise ApiError(404, "not_found", "no such file")
        return FileResponse(STATIC / name, media_type=allowed[name],
                            headers={"Content-Security-Policy": CSP, "Cache-Control": "no-cache"})

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        try:
            with lock:
                version = max(store.applied_migrations(conn))
                conn.execute("SELECT 1").fetchone()
        except Exception:
            return JSONResponse({"status": "not_ready", "reason": "database unavailable"}, status_code=503)
        if version != store.SCHEMA_VERSION:
            return JSONResponse({"status": "not_ready", "reason": "schema version mismatch"}, status_code=503)
        return {"status": "ready", "schema_version": version, "pipeline": runner.mode}

    app.router.on_shutdown.append(runner.close)
    return app
