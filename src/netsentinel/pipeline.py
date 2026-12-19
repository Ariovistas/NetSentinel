"""One pass of the analysis worker: feature windows first, then every detector family.

The API runs this after intake (inline in tests, debounced in a background thread when serving);
the CLI runs it after imports. It is idempotent, so running it twice changes nothing.
"""

from __future__ import annotations

import sqlite3

from . import detect, features


def run(conn: sqlite3.Connection, ws: str) -> dict:
    worker = features.run_worker(conn, ws)
    detections = detect.refresh(conn, ws)
    return {"features": worker, "detections": detections}
