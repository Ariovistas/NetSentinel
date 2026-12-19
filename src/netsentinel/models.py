"""ML anomaly lifecycle: train, report, promote, score, drift and rollback (plan C013).

* Inputs are ``fv1`` feature windows with ``ok`` coverage that are final (past the watermark).
  Degraded, unknown or missing minutes are never learned from or scored.
* The split is chronological: the oldest 60% of minutes train, the next 20% set the threshold
  (validation) and the newest 20% are held out (test). No future window leaks into training.
* Preprocessing is frozen with the model: feature order, log transform for bytes, median imputation
  (imputed inputs are listed on each alert), and a robust (median / IQR) scale fitted on the training split only.
* Artifacts are JSON with a SHA-256 checksum. A model whose checksum, feature version or feature list
  does not match is disabled with a reason instead of being used. Nothing is ever unpickled.
* A trained model is only a ``candidate``. An admin promotes it after reading the held-out report;
  there is no automatic retraining or promotion. Severe input drift disables scoring transparently.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import sqlite3
import statistics
import uuid
from collections import defaultdict

from . import __version__, analysis, features, iforest
from .schema import canonical_json, iso_us
from .store import Tx
from .workspace import audit, now_iso

MODEL_KIND = "iforest-v1"
INPUTS = ["conns", "unique_peers", "unique_dst_ports", "external_peers", "orig_bytes", "resp_bytes",
          "failed_frac", "dns_queries", "nxdomain_frac", "long_label_queries", "tls_sessions"]
LOG_INPUTS = {"orig_bytes", "resp_bytes"}
NULLABLE = {"orig_bytes", "resp_bytes", "failed_frac", "nxdomain_frac", "long_label_queries"}
MIN_TRAIN = 200
CONTAMINATION = 0.005
DRIFT_PSI = 0.25
SEVERE_PSI = 0.5
GROUP_GAP_US = 5 * analysis.BUCKET_US


class ModelError(Exception):
    pass


def column_names() -> list[str]:
    """Model columns. Unknown values are imputed with the training median; the count of imputed inputs is
    reported with each alert instead of being a column, because rare 0/1 flags dominate isolation."""
    return list(INPUTS)


def _raw(vec: dict, f: str) -> float | None:
    v = vec.get(f)
    if v is None:
        return None
    return math.log1p(v) if f in LOG_INPUTS else float(v)


def fit_preprocessor(vectors: list[dict]) -> dict:
    prep = {"inputs": INPUTS, "log_inputs": sorted(LOG_INPUTS), "nullable": sorted(NULLABLE), "median": {},
            "iqr": {}}
    for f in INPUTS:
        vals = sorted(v for v in (_raw(x, f) for x in vectors) if v is not None)
        if not vals:
            prep["median"][f], prep["iqr"][f] = 0.0, 1.0
            continue
        med = statistics.median(vals)
        q1 = vals[int(0.25 * (len(vals) - 1))]
        q3 = vals[int(0.75 * (len(vals) - 1))]
        prep["median"][f] = med
        prep["iqr"][f] = max(q3 - q1, 1.0)
    return prep


def transform(prep: dict, vec: dict) -> list[float]:
    row = []
    for f in prep["inputs"]:
        v = _raw(vec, f)
        if v is None:
            v = prep["median"][f]
        row.append((v - prep["median"][f]) / prep["iqr"][f])
    return row


def imputed(vec: dict) -> list[str]:
    return [f for f in INPUTS if vec.get(f) is None]


def eligible_windows(conn: sqlite3.Connection, ws: str) -> list[dict]:
    return [w for w in features.load_windows(conn, ws) if w["coverage"] == "ok" and w["final"]]


def chronological_split(windows: list[dict]) -> dict:
    buckets = sorted({w["bucket_start_us"] for w in windows})
    if len(buckets) < 10:
        raise ModelError("not enough eligible minutes to split chronologically")
    a = buckets[int(len(buckets) * 0.6)]
    b = buckets[int(len(buckets) * 0.8)]
    return {"train": [w for w in windows if w["bucket_start_us"] < a],
            "validation": [w for w in windows if a <= w["bucket_start_us"] < b],
            "test": [w for w in windows if w["bucket_start_us"] >= b],
            "boundaries": {"train_end": iso_us(a), "validation_end": iso_us(b),
                           "first": iso_us(buckets[0]), "last": iso_us(buckets[-1])}}


def _quantile(values: list[float], q: float) -> float:
    vals = sorted(values)
    if not vals:
        return 1.0
    pos = q * (len(vals) - 1)
    lo = math.floor(pos)
    hi = min(lo + 1, len(vals) - 1)
    return vals[lo] + (vals[hi] - vals[lo]) * (pos - lo)


def _bins(values: list[float]) -> list[float]:
    edges = sorted({round(_quantile(values, i / 10), 6) for i in range(1, 10)})
    return edges


def _hist(values: list[float], edges: list[float]) -> list[float]:
    counts = [0] * (len(edges) + 1)
    for v in values:
        i = 0
        while i < len(edges) and v > edges[i]:
            i += 1
        counts[i] += 1
    n = max(len(values), 1)
    return [max(c / n, 1e-4) for c in counts]


def psi(expected: list[float], actual: list[float]) -> float:
    return sum((a - e) * math.log(a / e) for e, a in zip(expected, actual, strict=True))


def checksum(artifact: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(artifact).encode()).hexdigest()


def train(conn: sqlite3.Connection, ws: str, *, seed: int = 27, n_trees: int = 100, actor: str = "cli") -> dict:
    windows = eligible_windows(conn, ws)
    split = chronological_split(windows)
    if len(split["train"]) < MIN_TRAIN:
        raise ModelError(f"need at least {MIN_TRAIN} eligible training windows, have {len(split['train'])}")
    prep = fit_preprocessor([w["features"] for w in split["train"]])
    x_train = [transform(prep, w["features"]) for w in split["train"]]
    forest = iforest.fit(x_train, n_trees=n_trees, seed=seed)
    val_scores = [iforest.score(forest, transform(prep, w["features"])) for w in split["validation"]]
    test_scores = [iforest.score(forest, transform(prep, w["features"])) for w in split["test"]]
    threshold = round(_quantile(val_scores, 1 - CONTAMINATION), 6) if val_scores else 0.7
    drift_bins = {}
    for i, col in enumerate(column_names()):
        vals = [r[i] for r in x_train]
        edges = _bins(vals)
        drift_bins[col] = {"edges": edges, "expected": _hist(vals, edges)}
    artifact = {"kind": MODEL_KIND, "feature_version": features.FEATURE_VERSION, "columns": column_names(),
                "preprocessor": prep, "forest": forest, "threshold": threshold, "drift_bins": drift_bins}
    report = {
        "split": {**split["boundaries"], "train_windows": len(split["train"]),
                  "validation_windows": len(split["validation"]), "test_windows": len(split["test"]),
                  "train_assets": len({w["asset"] for w in split["train"]})},
        "threshold": {"value": threshold, "rule": f"validation score quantile {1 - CONTAMINATION:.2f}"},
        "validation_alert_rate": round(sum(s >= threshold for s in val_scores) / max(len(val_scores), 1), 4),
        "test_alert_rate": round(sum(s >= threshold for s in test_scores) / max(len(test_scores), 1), 4),
        "test_score_quantiles": {q: round(_quantile(test_scores, q), 4) for q in (0.5, 0.9, 0.99)},
        "runtime": {"python": platform.python_version(), "netsentinel": __version__, "seed": seed,
                    "n_trees": n_trees, "sample_size": forest["sample_size"],
                    "range_margin": forest["range_margin"]},
        "limitations": "Unsupervised rarity score over one dataset. It does not identify attacks, and it will "
                       "flag rare but benign work. Labels in the evaluation harness are synthetic.",
    }
    model_id = str(uuid.uuid4())
    digest = checksum(artifact)
    with Tx(conn):
        conn.execute(
            """INSERT INTO models(id, workspace_id, kind, feature_version, status, params, artifact,
               artifact_sha256, report, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (model_id, ws, MODEL_KIND, features.FEATURE_VERSION, "candidate",
             json.dumps({"seed": seed, "n_trees": n_trees, "contamination": CONTAMINATION}),
             canonical_json(artifact), digest, json.dumps(report), now_iso()))
        audit(conn, ws, actor, "model.train", model_id)
    return get_model(conn, ws, model_id)


def _row(conn, ws, model_id):
    row = conn.execute("SELECT * FROM models WHERE workspace_id = ? AND id = ?", (ws, model_id)).fetchone()
    if row is None:
        raise LookupError(model_id)
    return row


def get_model(conn: sqlite3.Connection, ws: str, model_id: str, *, with_drift: bool = True) -> dict:
    row = _row(conn, ws, model_id)
    out = {"id": row["id"], "kind": row["kind"], "feature_version": row["feature_version"], "status": row["status"],
           "status_reason": row["status_reason"], "params": json.loads(row["params"]),
           "artifact_sha256": row["artifact_sha256"], "report": json.loads(row["report"]),
           "created_at": row["created_at"], "promoted_at": row["promoted_at"], "promoted_by": row["promoted_by"]}
    if with_drift:
        try:
            out["drift"] = drift(conn, ws, model_id)
        except ModelError as err:
            out["drift"] = {"status": "unavailable", "reason": str(err)}
    return out


def list_models(conn: sqlite3.Connection, ws: str) -> list[dict]:
    ids = [r["id"] for r in conn.execute("SELECT id FROM models WHERE workspace_id = ? ORDER BY created_at", (ws,))]
    return [get_model(conn, ws, i, with_drift=False) for i in ids]


def load_artifact(conn: sqlite3.Connection, ws: str, model_id: str) -> dict:
    """Load and verify a stored artifact. Raises ModelError with a stable reason on any mismatch."""
    row = _row(conn, ws, model_id)
    try:
        artifact = json.loads(row["artifact"])
    except json.JSONDecodeError:
        raise ModelError("artifact_corrupt") from None
    if checksum(artifact) != row["artifact_sha256"]:
        raise ModelError("artifact_checksum_mismatch")
    if artifact.get("feature_version") != features.FEATURE_VERSION or artifact.get("columns") != column_names():
        raise ModelError("feature_schema_mismatch")
    if artifact.get("kind") != MODEL_KIND:
        raise ModelError("unknown_model_kind")
    return artifact


def promote(conn: sqlite3.Connection, ws: str, model_id: str, *, actor: str) -> dict:
    row = _row(conn, ws, model_id)
    if row["status"] != "candidate":
        raise ModelError(f"only candidates can be promoted (this model is {row['status']})")
    report = json.loads(row["report"])
    if not report.get("split", {}).get("test_windows"):
        raise ModelError("promotion needs a held-out test report")
    load_artifact(conn, ws, model_id)
    with Tx(conn):
        conn.execute("UPDATE models SET status = 'retired', status_reason = 'replaced' WHERE workspace_id = ?"
                     " AND status = 'active'", (ws,))
        conn.execute("UPDATE models SET status = 'active', status_reason = NULL, promoted_at = ?, promoted_by = ?"
                     " WHERE id = ?", (now_iso(), actor, model_id))
        audit(conn, ws, actor, "model.promote", model_id)
    return get_model(conn, ws, model_id)


def disable(conn: sqlite3.Connection, ws: str, model_id: str, *, reason: str, actor: str) -> dict:
    _row(conn, ws, model_id)
    with Tx(conn):
        conn.execute("UPDATE models SET status = 'disabled', status_reason = ? WHERE id = ?", (reason[:120], model_id))
        audit(conn, ws, actor, "model.disable", f"{model_id}:{reason[:40]}")
    return get_model(conn, ws, model_id, with_drift=False)


def rollback(conn: sqlite3.Connection, ws: str, *, actor: str) -> dict:
    """Re-activate the most recently retired model (the active one, if any, is retired)."""
    prev = conn.execute("SELECT id FROM models WHERE workspace_id = ? AND status = 'retired'"
                        " ORDER BY promoted_at DESC LIMIT 1", (ws,)).fetchone()
    if prev is None:
        raise ModelError("there is no earlier model to roll back to")
    load_artifact(conn, ws, prev["id"])
    with Tx(conn):
        conn.execute("UPDATE models SET status = 'retired', status_reason = 'rolled_back' WHERE workspace_id = ?"
                     " AND status = 'active'", (ws,))
        conn.execute("UPDATE models SET status = 'active', status_reason = 'restored_by_rollback' WHERE id = ?",
                     (prev["id"],))
        audit(conn, ws, actor, "model.rollback", prev["id"])
    return get_model(conn, ws, prev["id"])


def active_model(conn: sqlite3.Connection, ws: str) -> str | None:
    row = conn.execute("SELECT id FROM models WHERE workspace_id = ? AND status = 'active'", (ws,)).fetchone()
    return row["id"] if row else None


def drift(conn: sqlite3.Connection, ws: str, model_id: str) -> dict:
    artifact = load_artifact(conn, ws, model_id)
    report = json.loads(_row(conn, ws, model_id)["report"])
    end = report["split"]["train_end"]
    recent = [w for w in eligible_windows(conn, ws) if iso_us(w["bucket_start_us"]) >= end]
    if len(recent) < 50:
        return {"status": "insufficient_recent_data", "recent_windows": len(recent)}
    rows = [transform(artifact["preprocessor"], w["features"]) for w in recent]
    cols = artifact["columns"]
    per = {}
    for col, spec in artifact["drift_bins"].items():
        i = cols.index(col)
        per[col] = round(psi(spec["expected"], _hist([r[i] for r in rows], spec["edges"])), 4)
    drifted = sorted(c for c, v in per.items() if v >= DRIFT_PSI)
    severe = sorted(c for c, v in per.items() if v >= SEVERE_PSI)
    return {"status": "severe" if len(severe) >= 3 else ("drift" if drifted else "stable"),
            "recent_windows": len(recent), "psi": per, "drifted_features": drifted,
            "rule": f"PSI >= {DRIFT_PSI} drift; >= {SEVERE_PSI} on 3+ features disables scoring"}


def score_windows(conn: sqlite3.Connection, ws: str) -> tuple[list[dict], dict]:
    """Score eligible windows with the active model (cached by input revision) and group the alerts."""
    model_id = active_model(conn, ws)
    if model_id is None:
        return [], {"status": "inactive", "reason": "no promoted model; train and promote one to enable ML scoring"}
    try:
        artifact = load_artifact(conn, ws, model_id)
    except ModelError as err:
        disable(conn, ws, model_id, reason=str(err), actor="worker")
        return [], {"status": "disabled", "reason": str(err), "model_id": model_id}
    d = drift(conn, ws, model_id)
    if d.get("status") == "severe":
        disable(conn, ws, model_id, reason="distribution_drift", actor="worker")
        return [], {"status": "disabled", "reason": "distribution_drift", "model_id": model_id, "drift": d}
    cached = {(r["asset"], r["bucket_start_us"]): (r["input_revision"], r["score"]) for r in conn.execute(
        "SELECT asset, bucket_start_us, input_revision, score FROM model_scores WHERE model_id = ?", (model_id,))}
    prep, forest, thr = artifact["preprocessor"], artifact["forest"], artifact["threshold"]
    flagged: dict[str, list] = defaultdict(list)
    fresh = []
    for w in eligible_windows(conn, ws):
        key = (w["asset"], w["bucket_start_us"])
        hit = cached.get(key)
        if hit is not None and hit[0] == w["input_revision"]:
            s = hit[1]
        else:
            s = iforest.score(forest, transform(prep, w["features"]))
            fresh.append((model_id, ws, w["asset"], w["bucket_start_us"], w["input_revision"], s))
        if s >= thr:
            flagged[w["asset"]].append((w, s))
    if fresh:
        with Tx(conn):
            conn.executemany(
                """INSERT INTO model_scores(model_id, workspace_id, asset, bucket_start_us, input_revision, score)
                   VALUES (?,?,?,?,?,?) ON CONFLICT(model_id, asset, bucket_start_us)
                   DO UPDATE SET input_revision = excluded.input_revision, score = excluded.score""", fresh)
    out = []
    for asset, hits in sorted(flagged.items()):
        groups: list[list] = []
        for w, s in sorted(hits, key=lambda h: h[0]["bucket_start_us"]):
            if groups and w["bucket_start_us"] - groups[-1][-1][0]["bucket_start_us"] <= GROUP_GAP_US:
                groups[-1].append((w, s))
            else:
                groups.append([(w, s)])
        for g in groups:
            top_w, top_s = max(g, key=lambda h: h[1])
            scaled = transform(prep, top_w["features"])
            cols = artifact["columns"]
            devs = sorted(((cols[i], scaled[i]) for i in range(len(cols))),
                          key=lambda kv: -abs(kv[1]))[:3]
            first, last = g[0][0]["bucket_start_us"], g[-1][0]["bucket_start_us"] + analysis.BUCKET_US - 1
            out.append({
                "group_key": f"ml|{model_id}|{asset}|{g[0][0]['bucket_start_us']}", "kind": "ml_anomaly",
                "policy": f"{MODEL_KIND} model {model_id[:8]} threshold {thr}", "severity": "unrated",
                "src_ip": asset, "dst_ip": None,
                "title": f"Isolation Forest: unusual minute{'s' if len(g) > 1 else ''} for {asset}",
                "first_us": first, "last_us": last,
                "facts": {"model_id": model_id, "max_score": round(top_s, 4), "threshold": thr,
                          "windows": len(g), "peak_window": top_w["bucket_start"],
                          "feature_values": top_w["features"],
                          "largest_deviations": {k: round(v, 2) for k, v in devs},
                          "imputed_inputs": imputed(top_w["features"]),
                          "note": "Deviations are robust-scaled inputs, shown to explain the score; the forest "
                                  "itself gives no attribution. A high score means rare, not malicious."},
                "links": {}, "windows": [(w["asset"], w["bucket_start_us"]) for w, _ in g],
            })
    status = {"status": "scoring", "model_id": model_id, "scored_now": len(fresh), "drift": d.get("status")}
    return out, status
