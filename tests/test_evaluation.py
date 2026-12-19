"""Evaluation harness: metrics math, incident matching and the written report (plan C015)."""

from netsentinel import evaluation


def test_average_precision_perfect_and_worst():
    assert evaluation.average_precision([(0.9, True), (0.8, True), (0.1, False)]) == 1.0
    worst = evaluation.average_precision([(0.9, False), (0.8, False), (0.1, True)])
    assert 0 < worst < 0.5


def test_average_precision_no_positives():
    assert evaluation.average_precision([(0.9, False)]) == 0.0


def test_pr_curve_monotone_recall():
    scored = [(i / 100, i % 7 == 0) for i in range(100)]
    pts = evaluation.pr_curve(scored)
    recalls = [r for r, _ in pts]
    assert recalls == sorted(recalls) and all(0 <= p <= 1 for _, p in pts)


def test_incident_report_counts_misses():
    labels = {"incidents": [{"label": "x", "malicious": True, "src_ip": "10.0.0.1", "dst_ip": None,
                             "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:10:00Z",
                             "expected_kinds": ["beacon_periodicity"]}], "hosts": ["10.0.0.1"]}
    rep = evaluation.incident_report([], labels)
    assert rep["incident_recall"] == 0.0 and rep["incidents"][0]["detected"] is False


def test_harness_run_writes_report_and_charts(tmp_path):
    rep = evaluation.run(hours=2.0, hosts=12, seed=3, out=tmp_path)
    assert rep["incidents"]["incident_recall"] == 1.0
    assert (tmp_path / "eval-report.json").exists() and (tmp_path / "pr-curve.svg").exists()
    assert (tmp_path / "detections-by-family.svg").read_text().startswith("<svg")
    md = (tmp_path / "eval-report.md").read_text()
    assert "Incident recall" in md and "| Family |" in md
