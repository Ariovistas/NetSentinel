"""Evaluation harness over a labelled synthetic scenario (plan T012/T013, "honest evaluation").

Two views:

* **Incidents**: does each labelled incident get at least one detection from the families expected to
  catch it, and how many detections from each family land on nothing (false positives)?
* **Windows**: rank every eligible (asset, minute) window by the Isolation Forest score and by a robust
  per-asset MAD score, then compare average precision (area under the precision-recall curve) and recall at
  each method's own operating threshold. Only incidents that change per-minute behaviour are window
  positives (port scan, DNS tunnel, NXDOMAIN burst, upload); a 60 s beacon does not change any one minute.

Labels are synthetic and the scenario is small. The numbers describe this dataset, not the real world.
"""

from __future__ import annotations

import json
import statistics
import tempfile
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from . import __version__, casework, detect, features, ingest, models, pipeline, scenarios, store, workspace
from .schema import iso_us

WINDOW_LABELS = {"port_scan", "dns_tunnel", "dga_nxdomain", "exfil_upload"}
TOLERANCE_US = 120_000_000
FAMILIES = ["signature", "baseline_anomaly", "beacon_periodicity", "dns_tunnel", "nxdomain_burst", "tls_legacy",
            "upload_volume", "ml_anomaly"]


def _us(text: str) -> int:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return int(dt.timestamp()) * 1_000_000 + dt.microsecond


def _matches(det: dict, inc: dict, hosts: list[str]) -> bool:
    a, b = _us(inc["start"]) - TOLERANCE_US, _us(inc["end"]) + TOLERANCE_US
    first, last = _us(det["first_seen"]), _us(det["last_seen"])
    if last < a or first > b:
        return False
    if inc["src_ip"] == "*":
        return det["src_ip"] in hosts and (inc.get("dst_ip") is None or det["dst_ip"] == inc["dst_ip"])
    return det["src_ip"] == inc["src_ip"]


def incident_report(dets: list[dict], labels: dict) -> dict:
    incidents = labels["incidents"]
    malicious = [i for i in incidents if i["malicious"]]
    benign = [i for i in incidents if not i["malicious"]]
    per_family = {f: {"detections": 0, "true_positive": 0, "on_benign_lookalike": 0, "unmatched": 0}
                  for f in FAMILIES}
    caught: dict[str, set] = defaultdict(set)
    for d in dets:
        fam = per_family.setdefault(d["kind"], {"detections": 0, "true_positive": 0, "on_benign_lookalike": 0,
                                                "unmatched": 0})
        fam["detections"] += 1
        hit = [i for i in malicious if _matches(d, i, labels["hosts"])]
        if hit:
            fam["true_positive"] += 1
            for i in hit:
                caught[i["label"]].add(d["kind"])
        elif any(_matches(d, i, labels["hosts"]) for i in benign
                 if i["src_ip"] != "*" or i.get("dst_ip") == d["dst_ip"]):
            fam["on_benign_lookalike"] += 1
        else:
            fam["unmatched"] += 1
    for fam in per_family.values():
        fam["precision"] = round(fam["true_positive"] / fam["detections"], 3) if fam["detections"] else None
    rows = []
    for i in malicious:
        fams = sorted(caught.get(i["label"], set()))
        rows.append({"incident": i["label"], "src_ip": i["src_ip"], "expected": i["expected_kinds"],
                     "caught_by": fams, "detected": bool(fams),
                     "expected_family_hit": bool(set(fams) & set(i["expected_kinds"]))})
    return {"incidents": rows, "families": per_family,
            "incident_recall": round(sum(r["detected"] for r in rows) / len(rows), 3) if rows else None,
            "detections_total": len(dets)}


def average_precision(scored: list[tuple[float, bool]]) -> float:
    positives = sum(1 for _, y in scored if y)
    if not positives:
        return 0.0
    hits, total = 0, 0.0
    for rank, (_, y) in enumerate(sorted(scored, key=lambda t: -t[0]), 1):
        if y:
            hits += 1
            total += hits / rank
    return round(total / positives, 4)


def pr_curve(scored: list[tuple[float, bool]], points: int = 40) -> list[tuple[float, float]]:
    positives = sum(1 for _, y in scored if y) or 1
    ordered = sorted(scored, key=lambda t: -t[0])
    out, hits = [], 0
    step = max(1, len(ordered) // (points * 4))
    for rank, (_, y) in enumerate(ordered, 1):
        hits += y
        if rank % step == 0 or rank == len(ordered):
            out.append((round(hits / positives, 4), round(hits / rank, 4)))
        if hits == positives and rank > positives * 3:
            out.append((1.0, round(hits / rank, 4)))
            break
    return out


def _mad_scores(train: list[dict], windows: list[dict]) -> dict[tuple[str, int], float]:
    per_asset: dict[str, list[dict]] = defaultdict(list)
    for w in train:
        per_asset[w["asset"]].append(w["features"])
    base: dict[str, dict[str, tuple[float, float]]] = {}
    for asset, rows in per_asset.items():
        base[asset] = {}
        for f in models.INPUTS:
            vals = [models._raw(r, f) for r in rows]
            vals = [v for v in vals if v is not None]
            if len(vals) < 10:
                continue
            med = statistics.median(vals)
            mad = statistics.median([abs(v - med) for v in vals])
            base[asset][f] = (med, max(1.4826 * mad, 1.0))
    out = {}
    for w in windows:
        b = base.get(w["asset"], {})
        zs = [(models._raw(w["features"], f) - m) / s for f, (m, s) in b.items()
              if models._raw(w["features"], f) is not None]
        out[(w["asset"], w["bucket_start_us"])] = round(max(zs, default=0.0), 4)
    return out


def window_report(conn, ws: str, labels: dict, model_id: str) -> dict:
    artifact = models.load_artifact(conn, ws, model_id)
    windows = models.eligible_windows(conn, ws)
    split = models.chronological_split(windows)
    spans = [(i["src_ip"], _us(i["start"]), _us(i["end"])) for i in labels["incidents"]
             if i["label"] in WINDOW_LABELS]

    def positive(w: dict) -> bool:
        return any(w["asset"] == ip and a <= w["bucket_start_us"] < b for ip, a, b in spans)

    mad = _mad_scores(split["train"], windows)
    held_out = split["validation"] + split["test"]
    mad_val = sorted(mad[(w["asset"], w["bucket_start_us"])] for w in split["validation"])
    mad_thr = max(6.0, mad_val[int(len(mad_val) * (1 - models.CONTAMINATION))] if mad_val else 6.0)
    out = {"positive_rule": "window belongs to a labelled port scan, DNS tunnel, NXDOMAIN burst or upload",
           "operating_points": {"iforest": f"score >= {artifact['threshold']} (validation quantile)",
                                "robust_mad": f"max robust z >= {round(mad_thr, 2)} (validation quantile, "
                                              "at least 6)"},
           "subsets": {}, "curves": {}}
    for name, subset in (("all_windows", windows), ("held_out", held_out)):
        if_scored = [(models.iforest.score(artifact["forest"], models.transform(artifact["preprocessor"],
                                                                                w["features"])), positive(w))
                     for w in subset]
        mad_scored = [(mad[(w["asset"], w["bucket_start_us"])], positive(w)) for w in subset]
        positives = sum(y for _, y in if_scored)
        row = {"windows": len(subset), "positives": positives}
        for key, scored, thr in (("iforest", if_scored, artifact["threshold"]), ("robust_mad", mad_scored, mad_thr)):
            flagged = [y for s, y in scored if s >= thr]
            row[key] = {"average_precision": average_precision(scored),
                        "recall_at_threshold": round(sum(flagged) / positives, 3) if positives else None,
                        "precision_at_threshold": round(sum(flagged) / len(flagged), 3) if flagged else None,
                        "flagged": len(flagged)}
            if name == "all_windows":
                out["curves"][key] = pr_curve(scored)
        out["subsets"][name] = row
    return out


# --------------------------------------------------------------------------- charts (plain SVG, no deps)

def _svg(width: int, height: int, body: str, title: str) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
            f'height="{height}" role="img" aria-label="{title}" font-family="Inter,Segoe UI,Arial,sans-serif">'
            f'<rect width="100%" height="100%" fill="#0f172a"/>{body}</svg>\n')


def pr_chart(curves: dict, ap: dict) -> str:
    w, h, left, top, size = 560, 380, 60, 40, 280
    colors = {"iforest": "#38bdf8", "robust_mad": "#f59e0b"}
    names = {"iforest": "Isolation Forest", "robust_mad": "Robust MAD"}
    parts = [f'<text x="{left}" y="24" fill="#e2e8f0" font-size="15" font-weight="600">'
             'Precision-recall over all eligible windows</text>']
    for i in range(6):
        v = i / 5
        y = top + size - v * size
        x = left + v * size
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + size}" y2="{y:.1f}" stroke="#1e293b"/>')
        parts.append(f'<text x="{left - 8}" y="{y + 4:.1f}" fill="#94a3b8" font-size="11" text-anchor="end">'
                     f'{v:.1f}</text>')
        parts.append(f'<text x="{x:.1f}" y="{top + size + 18}" fill="#94a3b8" font-size="11" '
                     f'text-anchor="middle">{v:.1f}</text>')
    parts.append(f'<text x="{left + size / 2}" y="{top + size + 36}" fill="#cbd5e1" font-size="12" '
                 'text-anchor="middle">recall</text>')
    parts.append(f'<text x="16" y="{top + size / 2}" fill="#cbd5e1" font-size="12" text-anchor="middle" '
                 f'transform="rotate(-90 16 {top + size / 2})">precision</text>')
    for k, pts in curves.items():
        path = " ".join(f"{left + r * size:.1f},{top + size - p * size:.1f}" for r, p in pts)
        parts.append(f'<polyline points="{path}" fill="none" stroke="{colors[k]}" stroke-width="2.5"/>')
    for n, k in enumerate(curves):
        y = top + 20 + n * 26
        parts.append(f'<rect x="{left + size + 24}" y="{y - 10}" width="14" height="14" rx="3" fill="{colors[k]}"/>')
        parts.append(f'<text x="{left + size + 44}" y="{y + 1}" fill="#e2e8f0" font-size="13">{names[k]}</text>')
        parts.append(f'<text x="{left + size + 44}" y="{y + 15}" fill="#94a3b8" font-size="11">'
                     f'AP {ap[k]:.3f}</text>')
    return _svg(w, h, "".join(parts), "Precision-recall curves")


def family_chart(families: dict) -> str:
    rows = [(k, v) for k, v in families.items() if v["detections"]]
    w, bar_h, gap, left = 620, 22, 10, 170
    h = 60 + len(rows) * (bar_h + gap) + 30
    scale = (w - left - 60) / max(max(v["detections"] for _, v in rows), 1) if rows else 1
    parts = ['<text x="20" y="26" fill="#e2e8f0" font-size="15" font-weight="600">Detections by family: '
             'matched an incident vs. not</text>']
    for i, (k, v) in enumerate(rows):
        y = 50 + i * (bar_h + gap)
        tp = v["true_positive"] * scale
        other = (v["detections"] - v["true_positive"]) * scale
        parts.append(f'<text x="{left - 10}" y="{y + 15}" fill="#cbd5e1" font-size="12" text-anchor="end">{k}</text>')
        parts.append(f'<rect x="{left}" y="{y}" width="{tp:.1f}" height="{bar_h}" rx="3" fill="#22c55e"/>')
        parts.append(f'<rect x="{left + tp:.1f}" y="{y}" width="{other:.1f}" height="{bar_h}" rx="3" '
                     'fill="#f43f5e"/>')
        parts.append(f'<text x="{left + tp + other + 8:.1f}" y="{y + 15}" fill="#94a3b8" font-size="11">'
                     f'{v["true_positive"]}/{v["detections"]}</text>')
    y = h - 18
    parts.append(f'<rect x="{left}" y="{y - 10}" width="12" height="12" fill="#22c55e"/><text x="{left + 18}" '
                 f'y="{y}" fill="#cbd5e1" font-size="11">overlaps a labelled incident</text>')
    parts.append(f'<rect x="{left + 220}" y="{y - 10}" width="12" height="12" fill="#f43f5e"/><text '
                 f'x="{left + 238}" y="{y}" fill="#cbd5e1" font-size="11">benign look-alike or unmatched</text>')
    return _svg(w, h, "".join(parts), "Detections by family")


# --------------------------------------------------------------------------- run

def run(*, hours: float = 4.0, hosts: int = 16, seed: int = 27, out: str | Path | None = None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "office"
        scen = scenarios.generate(data, hours=hours, hosts=hosts, seed=seed)
        labels = scen.labels()
        conn = store.connect(Path(tmp) / "eval.db")
        ws = workspace.create_workspace(conn, "evaluation", retain_names=True)["workspace_id"]
        t0 = time.perf_counter()
        summary = ingest.import_directory(conn, ws, data, label="office")
        t1 = time.perf_counter()
        pipeline.run(conn, ws)
        t2 = time.perf_counter()
        model = models.train(conn, ws, seed=seed, actor="eval")
        t3 = time.perf_counter()
        models.promote(conn, ws, model["id"], actor="eval")
        detect.refresh(conn, ws)
        t4 = time.perf_counter()
        dets = casework.list_detections(conn, ws)
        report = {
            "schema": "ns.eval.v1", "netsentinel": __version__, "feature_version": features.FEATURE_VERSION,
            "scenario": {k: labels[k] for k in ("scenario", "seed", "start", "minutes")} | {
                "hosts": len(labels["hosts"]), "events": summary["accepted"]},
            "timing_seconds": {"import": round(t1 - t0, 2), "features_and_rules": round(t2 - t1, 2),
                               "train": round(t3 - t2, 2), "score_and_correlate": round(t4 - t3, 2),
                               "events_per_second_import": int(summary["accepted"] / max(t1 - t0, 1e-6))},
            "model": {"id": model["id"], "report": model["report"]},
            "incidents": incident_report(dets, labels),
            "windows": window_report(conn, ws, labels, model["id"]),
            "generated_from": "seeded synthetic scenario; timings depend on the machine",
        }
        conn.close()
    if out:
        write(report, Path(out))
    return report


def markdown(report: dict) -> str:
    inc = report["incidents"]
    lines = [f"# Evaluation (scenario `{report['scenario']['scenario']}`, seed {report['scenario']['seed']})", "",
             f"{report['scenario']['hosts']} hosts, {report['scenario']['minutes']} minutes, "
             f"{report['scenario']['events']} events. Labels are synthetic; see "
             "docs/DETECTIONS.md for what each family looks for.", "",
             f"Incident recall (any family): **{inc['incident_recall']}**", "",
             "| Incident | Source | Caught by | Expected family hit |", "|---|---|---|---|"]
    for r in inc["incidents"]:
        lines.append(f"| {r['incident']} | {r['src_ip']} | {', '.join(r['caught_by']) or 'missed'} | "
                     f"{'yes' if r['expected_family_hit'] else 'no'} |")
    lines += ["", "| Family | Detections | On an incident | On a benign look-alike | Unmatched | Precision |",
              "|---|---|---|---|---|---|"]
    for k, v in inc["families"].items():
        lines.append(f"| {k} | {v['detections']} | {v['true_positive']} | {v['on_benign_lookalike']} | "
                     f"{v['unmatched']} | {v['precision'] if v['precision'] is not None else '-'} |")
    win = report["windows"]
    lines += ["", f"Window ranking ({win['positive_rule']}):", "",
              "| Subset | Windows | Positives | IF AP | MAD AP | IF recall@thr | MAD recall@thr | IF flagged | "
              "MAD flagged |", "|---|---|---|---|---|---|---|---|---|"]
    for name, row in win["subsets"].items():
        i, m = row["iforest"], row["robust_mad"]
        lines.append(f"| {name} | {row['windows']} | {row['positives']} | {i['average_precision']} | "
                     f"{m['average_precision']} | {i['recall_at_threshold']} | {m['recall_at_threshold']} | "
                     f"{i['flagged']} | {m['flagged']} |")
    t = report["timing_seconds"]
    lines += ["", f"Timing on the machine that ran it: import {t['import']} s "
              f"({t['events_per_second_import']} events/s), features and rules {t['features_and_rules']} s, "
              f"training {t['train']} s, scoring and correlation {t['score_and_correlate']} s.", ""]
    return "\n".join(lines)


def write(report: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "eval-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "eval-report.md").write_text(markdown(report), encoding="utf-8")
    ap = {k: report["windows"]["subsets"]["all_windows"][k]["average_precision"] for k in ("iforest", "robust_mad")}
    (out / "pr-curve.svg").write_text(pr_chart(report["windows"]["curves"], ap), encoding="utf-8")
    (out / "detections-by-family.svg").write_text(family_chart(report["incidents"]["families"]), encoding="utf-8")


def stamp() -> str:
    return iso_us(int(time.time() * 1_000_000))
