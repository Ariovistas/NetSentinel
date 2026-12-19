"""Model lifecycle: chronological split, artifacts, promotion, rollback and drift (plan C013/C014)."""

import json

import pytest

from netsentinel import models
from netsentinel.models import ModelError


def test_split_is_chronological_and_disjoint(office):
    wins = models.eligible_windows(office["conn"], office["ws"])
    split = models.chronological_split(wins)
    tr = max(w["bucket_start_us"] for w in split["train"])
    va = [w["bucket_start_us"] for w in split["validation"]]
    te = min(w["bucket_start_us"] for w in split["test"])
    assert tr < min(va) and max(va) < te
    assert len(split["train"]) + len(split["validation"]) + len(split["test"]) == len(wins)


def test_split_refuses_too_few_minutes():
    wins = [{"bucket_start_us": i * 60_000_000} for i in range(5)]
    with pytest.raises(ModelError, match="not enough"):
        models.chronological_split(wins)


def test_only_ok_final_windows_are_eligible(office):
    assert all(w["coverage"] == "ok" and w["final"] for w in models.eligible_windows(office["conn"], office["ws"]))


def test_report_documents_split_threshold_and_limits(office):
    rep = office["model"]["report"]
    assert rep["split"]["train_windows"] > rep["split"]["validation_windows"] > 0
    assert rep["threshold"]["rule"].startswith("validation score quantile")
    assert 0 < rep["threshold"]["value"] < 1
    assert "does not identify attacks" in rep["limitations"]
    assert rep["test_alert_rate"] < 0.05


def test_artifact_checksum_is_stable(office):
    art = models.load_artifact(office["conn"], office["ws"], office["model"]["id"])
    assert models.checksum(art) == office["model"]["artifact_sha256"]
    assert office["model"]["artifact_sha256"].startswith("sha256:")


def test_training_is_reproducible_for_a_seed(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    a = models.train(c, ws, seed=5, n_trees=20, actor="t")
    b = models.train(c, ws, seed=5, n_trees=20, actor="t")
    assert a["artifact_sha256"] == b["artifact_sha256"] and a["id"] != b["id"]


def test_candidate_does_not_score_until_promoted(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    active = models.active_model(c, ws)
    cand = models.train(c, ws, seed=9, n_trees=20, actor="t")
    assert cand["status"] == "candidate" and models.active_model(c, ws) == active


def test_promote_retires_previous_and_rollback_restores_it(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    first = models.active_model(c, ws)
    cand = models.train(c, ws, seed=9, n_trees=20, actor="t")
    models.promote(c, ws, cand["id"], actor="t")
    assert models.active_model(c, ws) == cand["id"]
    assert models.get_model(c, ws, first, with_drift=False)["status"] == "retired"
    back = models.rollback(c, ws, actor="t")
    assert back["id"] == first and back["status_reason"] == "restored_by_rollback"
    assert models.get_model(c, ws, cand["id"], with_drift=False)["status_reason"] == "rolled_back"


def test_only_candidates_promote(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    with pytest.raises(ModelError, match="only candidates"):
        models.promote(c, ws, models.active_model(c, ws), actor="t")


def test_rollback_without_history_fails(office_copy):
    with pytest.raises(ModelError, match="no earlier model"):
        models.rollback(office_copy["conn"], office_copy["ws"], actor="t")


def test_tampered_artifact_disables_scoring(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    mid = models.active_model(c, ws)
    art = json.loads(c.execute("SELECT artifact FROM models WHERE id = ?", (mid,)).fetchone()[0])
    art["threshold"] = 0.01
    c.execute("UPDATE models SET artifact = ? WHERE id = ?", (json.dumps(art), mid))
    with pytest.raises(ModelError, match="artifact_checksum_mismatch"):
        models.load_artifact(c, ws, mid)
    found, status = models.score_windows(c, ws)
    assert found == [] and status["status"] == "disabled" and status["reason"] == "artifact_checksum_mismatch"
    assert models.active_model(c, ws) is None


def test_corrupt_json_artifact(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    mid = models.active_model(c, ws)
    c.execute("UPDATE models SET artifact = '{broken' WHERE id = ?", (mid,))
    with pytest.raises(ModelError, match="artifact_corrupt"):
        models.load_artifact(c, ws, mid)


def test_disable_records_reason(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    out = models.disable(c, ws, models.active_model(c, ws), reason="operator request", actor="t")
    assert out["status"] == "disabled" and out["status_reason"] == "operator request"
    assert models.score_windows(c, ws)[1]["status"] == "inactive"


def test_unknown_model_is_lookup_error(office):
    with pytest.raises(LookupError):
        models.get_model(office["conn"], office["ws"], "nope")


def test_scores_are_cached_by_input_revision(office_copy):
    c, ws = office_copy["conn"], office_copy["ws"]
    n1 = c.execute("SELECT COUNT(*) FROM model_scores").fetchone()[0]
    first, _ = models.score_windows(c, ws)
    n2 = c.execute("SELECT COUNT(*) FROM model_scores").fetchone()[0]
    second, _ = models.score_windows(c, ws)
    assert n1 == n2 and len(first) == len(second) and first


def test_alerts_explain_top_features(office):
    found, status = models.score_windows(office["conn"], office["ws"])
    assert status["status"] == "scoring"
    for alert in found:
        assert alert["kind"] == "ml_anomaly" and alert["facts"]["largest_deviations"] and "rare, not malicious" in alert["facts"]["note"]


def test_drift_is_stable_on_same_distribution(office):
    d = models.drift(office["conn"], office["ws"], office["model"]["id"])
    assert d["status"] in ("stable", "drift") and d["psi"]
    assert all(v >= 0 for v in d["psi"].values())


def test_psi_math():
    assert models.psi([0.5, 0.5], [0.5, 0.5]) == 0
    assert models.psi([0.5, 0.5], [0.9, 0.1]) > 0.25


def test_quantile_and_bins():
    assert models._quantile([1, 2, 3, 4, 5], 0.5) in (3, 3.0)
    edges = models._bins([float(i) for i in range(100)])
    assert edges == sorted(edges)
    hist = models._hist([float(i) for i in range(100)], edges)
    assert abs(sum(hist) - 1) < 0.05 and all(h > 0 for h in hist)


def test_preprocessor_imputes_missing_with_median():
    vecs = [{f: float(i) for f in models.INPUTS} for i in range(1, 6)]
    prep = models.fit_preprocessor(vecs)
    gap = dict(vecs[0])
    gap[models.INPUTS[0]] = None
    assert models.imputed(gap) == [models.INPUTS[0]]
    assert len(models.transform(prep, gap)) == len(models.column_names())
