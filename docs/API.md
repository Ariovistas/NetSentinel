# HTTP API

All routes are under `/v1` and return JSON. Errors use one flat envelope, and raw record content is never echoed
back:

```json
{"code": "not_found", "message": "no such detection", "request_id": "3f9c0d1e2a4b5c6d", "retryable": false}
```

## Authentication

* **Console:** `POST /v1/auth/login` sets an `HttpOnly`, `SameSite=Strict` session cookie and returns a
  `csrf_token`. Every state-changing request with the cookie must send it as `X-CSRF-Token`. Five failed logins
  within five minutes lock that username for the rest of the window.
* **Tokens:** `Authorization: Bearer <token>` for scripts and sensors. Tokens are stored hashed. Sensor tokens
  only reach `/v1/sensor/*`.
* **Roles:** `viewer` (read), `operator` (imports, reviews, investigations, pipeline, exports), `admin` (users,
  scopes, sensors, models, backups, retention, audit, metrics).

## Routes

| Area | Routes |
|---|---|
| Session | `POST /auth/login`, `POST /auth/logout`, `GET /me` |
| Users (admin) | `GET/POST /users`, `POST /users/{id}/revoke-sessions` |
| Scopes and sensors (admin) | `GET/POST /scopes`, `GET/POST /sensors`, `POST /sensors/{id}/revoke`, `POST /sensors/enroll` (enrollment code in, token out) |
| Sensor transport | `POST /sensor/batches`, `POST /sensor/heartbeat`, `GET /sensor/capture-check` |
| Imports | `GET/POST /imports` (JSON body with files as text or base64, `?wait=true` to block), `GET /imports/{id}`, `POST /imports/{id}/cancel` |
| Data | `GET /overview`, `GET /events` (filters + signed cursor), `GET /events/{id}`, `GET /windows`, `GET /features`, `GET /assets`, `GET /assets/{address}`, `GET /topology` |
| Detections | `GET /detections`, `GET /detections/{id}`, `GET /detections/{id}/graph`, `POST /detections/{id}/reviews` (needs `expected_version`) |
| Investigations | `GET/POST /investigations`, `GET /investigations/{id}`, `POST .../detections`, `POST .../notes`, `POST .../status` |
| Pipeline and models | `GET /pipeline`, `POST /pipeline/run`, `GET /models`, `GET /models/{id}`, `POST /models/train`, `POST /models/{id}/promote`, `POST /models/{id}/disable`, `POST /models/rollback` |
| Exports | `POST /exports`, `GET /exports/{id}` |
| Admin | `GET /audit`, `GET /admin/status`, `GET/POST /admin/backups`, `POST /admin/retention` |
| Unversioned | `GET /healthz`, `GET /readyz`, `GET /metrics` (admin), `GET /` (console) |

The OpenAPI schema is at `/openapi.json` and the interactive docs at `/docs` while the server runs.

## Example: send a batch as a sensor

```bash
curl -s -X POST http://127.0.0.1:8027/v1/sensor/batches \
  -H "Authorization: Bearer $SENSOR_TOKEN" -H 'Content-Type: application/json' \
  -d '{"schema_version": "ns.batch.v1", "epoch": "6f1c2a4e-0000-4000-8000-000000000001", "batch_id": "c000000000001-001",
       "records": [{"stream": "zeek.conn", "source": "conn.log", "offset": 1, "data": "{...one Zeek JSON line...}"}]}'
```

`epoch` is a UUID the collector picks when its spool is created; `offset` is the line number in the source file.
The answer is a receipt (`accepted`, `duplicate_records`, `rejected`, `rejection_codes`, `digest`). Sending the same batch again returns
the same receipt with `"duplicate": true`; the same `batch_id` with different contents is `409 batch_digest_conflict`.
