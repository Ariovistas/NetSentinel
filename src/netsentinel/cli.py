"""Command line for NetSentinel.

Workspace: ``init``, ``import``, ``generate``, ``demo``, ``serve``, ``replay``, ``collect``.
Models: ``train``, ``models``, ``promote``, ``rollback``.  Evaluation: ``eval``, ``check-fixture``.
Operations: ``status``, ``create-user``, ``backup``, ``verify-backup``, ``restore``, ``retention``, ``migrate``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path

from . import (
    __version__,
    admin,
    analysis,
    casework,
    detect,
    evaluation,
    features,
    ingest,
    models,
    pipeline,
    scenarios,
    store,
    workspace,
)

REPO = Path(__file__).resolve().parents[2]
LAB_FIXTURE = REPO / "fixtures" / "lab"
GOLDEN = REPO / "fixtures" / "golden"
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def home(args) -> Path:
    return Path(args.home or os.environ.get("NETSENTINEL_HOME", ".netsentinel")).resolve()


def db_path(h: Path) -> Path:
    return h / "netsentinel.db"


def _load_creds(h: Path) -> dict | None:
    f = h / "credentials.json"
    return json.loads(f.read_text()) if f.exists() else None


def _save_creds(h: Path, creds: dict) -> None:
    f = h / "credentials.json"
    f.write_text(json.dumps(creds, indent=2))
    os.chmod(f, 0o600)


def _init(h: Path, name: str, retain_names: bool, admin_password: str | None = None) -> dict:
    h.mkdir(parents=True, exist_ok=True)
    conn = store.connect(db_path(h))
    creds = workspace.create_workspace(conn, name, retain_names=retain_names)
    creds["operator_token"] = workspace.add_user_token(conn, creds["workspace_id"], "operator", "local-operator")
    chosen = admin_password or os.environ.get("NETSENTINEL_ADMIN_PASSWORD")
    password = chosen or workspace.generate_password()
    workspace.create_user(conn, creds["workspace_id"], "admin", "admin", password, actor="setup")
    creds["console_user"] = "admin"
    # A password the operator chose is never written to disk or echoed; a generated one is kept (0600).
    creds["console_password"] = None if chosen else password
    _save_creds(h, creds)
    conn.close()
    return creds


def _pw(creds: dict) -> str:
    return creds.get("console_password") or "(the password you set in NETSENTINEL_ADMIN_PASSWORD)"


def _open(args) -> tuple[Path, dict, object]:
    h = home(args)
    creds = _load_creds(h)
    if not creds:
        print("No workspace here. Run `netsentinel demo` or `netsentinel init` first.", file=sys.stderr)
        raise SystemExit(2)
    return h, creds, store.connect(db_path(h))


def cmd_init(args) -> int:
    h = home(args)
    if _load_creds(h):
        print(f"Already initialized at {h}. Use --home for another workspace.")
        return 1
    creds = _init(h, args.name, not args.withhold_names)
    print(f"Created workspace '{args.name}' at {h}")
    print("Scope: synthetic-lab (replay and offline import only; live capture is never allowed)")
    print(f"Console sign-in: admin / {_pw(creds)}")
    print(f"Credentials saved to {h / 'credentials.json'} (readable only by you).")
    return 0


def _print_import(summary: dict, indent: str = "") -> None:
    if summary.get("replay"):
        print(f"{indent}REPLAY {summary['label']}: same files again -> {summary['last_replay_batches_unchanged']} of "
              f"{summary['batches']} batch(es) matched an earlier receipt, 0 new events")
        return
    print(f"{indent}IMPORT {summary['label']}: {summary['lines']} lines -> accepted {summary['accepted']}, "
          f"rejected {summary['rejected']}, duplicate records {summary['duplicate_records']} "
          f"[{summary.get('status', 'complete')}]")
    if summary["rejection_codes"]:
        print(f"{indent}  rejected by reason: " + ", ".join(f"{k}={v}" for k, v in summary["rejection_codes"].items()))
    if summary["unknown_fields"]:
        print(f"{indent}  unknown fields dropped (names only kept): " + ", ".join(summary["unknown_fields"]))


def cmd_import(args) -> int:
    h, creds, conn = _open(args)
    summary = ingest.import_directory(conn, creds["workspace_id"], args.directory, rerun=args.rerun)
    _print_import(summary)
    result = pipeline.run(conn, creds["workspace_id"])
    print(f"  feature buckets: {result['features']['buckets_published']}, detections: {result['detections']}")
    return 0


def cmd_generate(args) -> int:
    out = Path(args.out)
    scen = scenarios.generate(out, hours=args.hours, hosts=args.hosts, seed=args.seed)
    total = sum(scen.counts.values())
    print(f"Wrote scenario '{scen.name}' (seed {scen.seed}) to {out}: {total} lines, {len(scen.hosts)} hosts, "
          f"{len(scen.incidents)} labelled incidents ({sum(1 for i in scen.incidents if i.malicious)} malicious)")
    for name, n in sorted(scen.counts.items()):
        print(f"  {name:<18} {n:>7}")
    print("  labels.json        ground truth for `netsentinel eval` (never imported)")
    return 0


def _coverage_rows(wins: list[dict], width: int = 60) -> list[str]:
    marks = {"ok": "#", "degraded": "~", "unknown": "?", "no_data": "."}
    strip = "".join(marks[w["coverage"]] for w in wins)
    return [f"{wins[i]['bucket_start'][11:16]} [{strip[i:i + width]}]" for i in range(0, len(strip), width)]


def _step(n: int, text: str) -> None:
    print(f"\n[{n}] {text}")


def _demo_lab(h: Path, creds: dict) -> int:
    conn = store.connect(db_path(h))
    ws = creds["workspace_id"]
    _print_import(ingest.import_directory(conn, ws, LAB_FIXTURE, label="lab-fixture"))
    pipeline.run(conn, ws)
    _print_import(ingest.import_directory(conn, ws, LAB_FIXTURE, label="lab-fixture"))
    lo, hi = analysis.data_range(conn, ws)
    for row in _coverage_rows(analysis.windows(conn, ws, lo, hi)):
        print("  " + row)
    for d in casework.list_detections(conn, ws):
        print(f"  [{d['severity']:>7}] {d['first_seen'][11:16]} {d['title']}")
    return 0


def cmd_demo(args) -> int:
    h = home(args)
    started = time.perf_counter()
    existing = _load_creds(h)
    if args.if_empty and existing:
        conn = store.connect(db_path(h))
        n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        conn.close()
        if n:
            print(f"Workspace at {h} already has {n} events; skipping the demo.")
            return 0
    creds = existing or _init(h, "Northwind office (synthetic)", True)
    print(f"NetSentinel {__version__} demo - synthetic data only, no packet capture\n")
    if args.lab:
        if not LAB_FIXTURE.is_dir():
            print(f"Lab fixture not found at {LAB_FIXTURE}", file=sys.stderr)
            return 2
        return _demo_lab(h, creds)
    conn = store.connect(db_path(h))
    ws = creds["workspace_id"]

    _step(1, "Scope policy and sensor enrollment")
    check = workspace.capture_check(conn, ws, creds["replay_sensor_id"], "eth0")
    print(f"  replay sensor asks to capture on eth0 -> allowed={check['allowed']} ({check['reason']})")
    scope = workspace.create_scope(conn, ws, observation_domain="northwind-office-logs", mode="offline_import",
                                   owner_attestation="Demo: exported logs from a lab the operator owns.",
                                   actor="demo")
    reg = workspace.register_sensor(conn, ws, name=f"collector-{uuid.uuid4().hex[:4]}", scope_id=scope["id"],
                                    actor="demo")
    fp = "sha256:" + hashlib.sha256(b"demo collector config").hexdigest()
    enrolled = workspace.enroll_sensor(conn, reg["enrollment_code"], fp)
    print(f"  registered {reg['name']} in an offline_import scope; one-use code exchanged for its own token")
    try:
        workspace.enroll_sensor(conn, reg["enrollment_code"], fp)
    except workspace.AuthError as err:
        print(f"  reusing the same enrollment code -> refused ({err.code})")
    check = workspace.capture_check(conn, ws, enrolled["sensor_id"], "eth0")
    print(f"  collector asks to capture on eth0 -> allowed={check['allowed']} ({check['reason']})")

    _step(2, "Generate a seeded office scenario (labels kept aside for scoring)")
    data = h / "data" / "office"
    scen = scenarios.generate(data, hours=args.hours, hosts=args.hosts, seed=args.seed)
    print(f"  {sum(scen.counts.values())} log lines, {len(scen.hosts)} hosts, {scen.minutes} minutes -> {data}")

    _step(3, "Import, then replay the same files")
    first = ingest.import_directory(conn, ws, data, label="office")
    _print_import(first, "  ")
    total = conn.execute("SELECT COUNT(*) FROM events WHERE workspace_id = ?", (ws,)).fetchone()[0]
    _print_import(ingest.import_directory(conn, ws, data, label="office"), "  ")
    total2 = conn.execute("SELECT COUNT(*) FROM events WHERE workspace_id = ?", (ws,)).fetchone()[0]
    print(f"  logical event count before/after replay: {total} / {total2} "
          f"({'unchanged' if total == total2 else 'CHANGED'})")

    _step(4, "Coverage: minutes we can vouch for, not just minutes with traffic")
    result = pipeline.run(conn, ws)
    lo, hi = analysis.data_range(conn, ws)
    wins = analysis.windows(conn, ws, lo, hi)
    for row in _coverage_rows(wins):
        print("  " + row)
    cov = {s: sum(1 for w in wins if w["coverage"] == s) for s in analysis.COVERAGE_RANK}
    print("  # ok   ~ degraded (capture loss)   ? unknown   . no data (not zero!)")
    print(f"  minutes: ok {cov['ok']}, degraded {cov['degraded']}, unknown {cov['unknown']}, no data {cov['no_data']}")
    print(f"  feature buckets published: {result['features']['buckets_published']} "
          f"(feature version {features.FEATURE_VERSION})")
    print(f"  rule detections: {result['detections']['created']}")

    _step(5, "Train an Isolation Forest on the oldest 60% of clean minutes, then promote it")
    model = models.train(conn, ws, seed=args.seed, actor="demo")
    rep = model["report"]
    print(f"  model {model['id'][:8]} ({model['status']}): {rep['split']['train_windows']} train / "
          f"{rep['split']['validation_windows']} validation / {rep['split']['test_windows']} held-out windows")
    print(f"  threshold {rep['threshold']['value']:.3f} ({rep['threshold']['rule']}); held-out alert rate "
          f"{rep['test_alert_rate']}; artifact sha256 {model['artifact_sha256'][:19]}...")
    models.promote(conn, ws, model["id"], actor="demo")
    scored = detect.refresh(conn, ws)
    print(f"  promoted; rescoring added {scored['created']} ML detection(s)")

    _step(6, "Detections")
    dets = casework.list_detections(conn, ws)
    by_kind: dict[str, list] = {}
    for d in dets:
        by_kind.setdefault(d["kind"], []).append(d)
    for kind, items in sorted(by_kind.items(), key=lambda kv: -len(kv[1])):
        top = max(items, key=lambda d: ("low", "medium", "high", "critical").index(d["severity"])
                  if d["severity"] in ("low", "medium", "high", "critical") else 0)
        print(f"  {kind:<20} {len(items):>3}   e.g. [{top['severity']}] {top['title'][:70]}")

    _step(7, "Score against the scenario's labels")
    rep = evaluation.incident_report(dets, scenarios.load_labels(data))
    for r in rep["incidents"]:
        mark = "caught" if r["detected"] else "MISSED"
        print(f"  {r['incident']:<14} {r['src_ip']:<14} {mark:<7} by {', '.join(r['caught_by']) or '-'}")
    print(f"  incident recall {rep['incident_recall']}; precision by family: " + ", ".join(
        f"{k} {v['precision']}" for k, v in rep["families"].items() if v["detections"]))

    _step(8, "Casework: review, investigation, redacted export")
    beacon = next((d for d in dets if d["kind"] == "beacon_periodicity" and d["src_ip"] == "192.0.2.41"), None)
    picks = [d["id"] for d in dets if d["kind"] in ("beacon_periodicity", "upload_volume", "dns_tunnel")
             and d["src_ip"] in ("192.0.2.41", "192.0.2.29", "192.0.2.27")]
    if beacon:
        casework.add_review(conn, ws, beacon["id"], expected_version=beacon["review_version"],
                            disposition="confirmed_concern", reason="Demo: 60 s beacon to an unknown external host.",
                            actor="demo")
        print(f"  reviewed \"{beacon['title']}\" as confirmed_concern")
    inv = casework.create_investigation(conn, ws, title="Possible staged exfiltration (demo)",
                                        detection_ids=picks, actor="demo")
    casework.add_note(conn, ws, inv["id"], body="Beacon, DNS tunnel and large upload grouped for one review.",
                      actor="demo")
    print(f"  investigation '{inv['title']}' with {len(picks)} detection(s) and a note")
    export = casework.create_export(conn, ws, detection_ids=picks or None, redact=True, actor="demo")
    out = h / "exports"
    out.mkdir(exist_ok=True)
    m = export["manifest"]
    path = out / f"export-{m['export_id'][:8]}.json"
    path.write_text(json.dumps(export, indent=2))
    print(f"  redacted export: {m['detection_count']} detections, {m['evidence_count']} evidence links, "
          f"digest {m['content_digest'][:19]}... -> {path}")

    _step(9, "Backup and verify")
    manifest = admin.backup(conn, h / "backups")
    check = admin.verify(h / "backups" / manifest["file"])
    print(f"  {manifest['file']}: {manifest['bytes']} bytes, verify ok={check['ok']}")
    conn.close()
    print(f"\nDone in {time.perf_counter() - started:.1f} s. Next: `netsentinel serve` and sign in as "
          f"{creds['console_user']} / {_pw(creds)}")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from .api import create_app

    if args.host not in LOOPBACK and not args.allow_remote:
        print("Refusing to bind outside loopback without --allow-remote (put TLS in front first).", file=sys.stderr)
        return 2
    h = home(args)
    creds = _load_creds(h)
    if not creds:
        print("Run `netsentinel demo` or `netsentinel init` first.", file=sys.stderr)
        return 2
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host  # noqa: S104 - display only
    print(f"NetSentinel console: http://{shown}:{args.port}/")
    print(f"Sign in as {creds.get('console_user', 'admin')} (password in {h / 'credentials.json'}).")
    if args.host in LOOPBACK:
        print(f"Local operator link: http://{shown}:{args.port}/#token={creds['operator_token']}")
    print("Press Ctrl+C to stop.")
    uvicorn.run(create_app(db_path(h), worker="thread", backup_dir=h / "backups"), host=args.host,
                port=args.port, log_level="warning")
    return 0


def cmd_replay(args) -> int:
    """Send a directory of logs to a running server as the replay sensor (stand-in for the collector)."""
    import httpx

    h = home(args)
    creds = _load_creds(h) or {}
    token = args.token or creds.get("sensor_token")
    if not token:
        print("No sensor token: pass --token or run from the workspace home.", file=sys.stderr)
        return 2
    directory = Path(args.directory)
    records, manifest = [], []
    for path in sorted(p for p in directory.iterdir() if p.is_file()):
        stream = ingest.stream_for(path.name)
        if not stream:
            continue
        data = path.read_bytes()
        manifest.append((path.name, hashlib.sha256(data).hexdigest()))
        for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if line.strip():
                records.append({"stream": stream, "source": path.name, "offset": n, "data": line})
    epoch = str(uuid.uuid5(workspace.NAMESPACE, "replay|" + json.dumps(manifest)))
    with httpx.Client(base_url=args.url, headers={"Authorization": f"Bearer {token}"}, timeout=30) as client:
        for i, start in enumerate(range(0, len(records), ingest.MAX_RECORDS), 1):
            env = {"schema_version": ingest.BATCH_SCHEMA, "epoch": epoch, "batch_id": f"rp-{i:04d}",
                   "records": records[start:start + ingest.MAX_RECORDS]}
            resp = client.post("/v1/sensor/batches", json=env)
            body = resp.json()
            if resp.status_code != 200:
                print(f"batch {env['batch_id']}: HTTP {resp.status_code} {body.get('code')}: {body.get('message')}")
                return 1
            print(f"batch {body['batch_id']}: accepted {body['accepted']}, duplicate={body['duplicate']}, "
                  f"rejected {body['rejected']}, durable={body['durable']}")
    return 0


def cmd_collect(args) -> int:
    from . import collector

    settings = collector.Settings(directory=Path(args.dir), spool=Path(args.spool), server=args.server)
    col = collector.Collector(settings)
    if args.enroll and col.token:
        print(f"Already enrolled; keeping the token in {args.spool} and ignoring --enroll.")
    elif args.enroll:
        out = col.enroll(args.enroll)
        print(f"Enrolled as sensor {out['sensor_id']} (scope mode {out['scope_mode']}). Token kept in {args.spool}.")
        if not args.once and not args.loop:
            return 0
    if args.once:
        print(json.dumps(col.run_once()))
        print(json.dumps(col.heartbeat()))
        return 0
    col.run(interval=args.interval)
    return 0


def cmd_eval(args) -> int:
    report = evaluation.run(hours=args.hours, hosts=args.hosts, seed=args.seed, out=args.out)
    print(evaluation.markdown(report))
    if args.out:
        print(f"Wrote eval-report.json, eval-report.md, pr-curve.svg and detections-by-family.svg to {args.out}")
    return 0 if report["incidents"]["incident_recall"] == 1.0 or not args.strict else 1


def cmd_train(args) -> int:
    h, creds, conn = _open(args)
    pipeline.run(conn, creds["workspace_id"])
    model = models.train(conn, creds["workspace_id"], seed=args.seed, actor="cli")
    print(json.dumps({k: model[k] for k in ("id", "status", "artifact_sha256", "report")}, indent=2))
    print(f"\nCandidate {model['id']}. Read the held-out report above, then `netsentinel promote {model['id']}`.")
    return 0


def cmd_models(args) -> int:
    h, creds, conn = _open(args)
    active = models.active_model(conn, creds["workspace_id"])
    for m in models.list_models(conn, creds["workspace_id"]):
        flag = "*" if m["id"] == active else " "
        print(f"{flag} {m['id']}  {m['status']:<9} {m['created_at']}  {m.get('status_reason') or ''}")
    return 0


def cmd_promote(args) -> int:
    h, creds, conn = _open(args)
    out = models.promote(conn, creds["workspace_id"], args.model_id, actor="cli")
    print(f"Promoted {out['id']}; rescoring: {detect.refresh(conn, creds['workspace_id'])}")
    return 0


def cmd_rollback(args) -> int:
    h, creds, conn = _open(args)
    out = models.rollback(conn, creds["workspace_id"], actor="cli")
    print(json.dumps(out, indent=2))
    detect.refresh(conn, creds["workspace_id"])
    return 0


def cmd_status(args) -> int:
    h, creds, conn = _open(args)
    print(json.dumps(admin.status(conn, creds["workspace_id"]), indent=2))
    return 0


def cmd_create_user(args) -> int:
    h, creds, conn = _open(args)
    password = workspace.generate_password()
    user = workspace.create_user(conn, creds["workspace_id"], args.username, args.role, password, actor="cli")
    print(f"Created {user['username']} ({user['role']}). Initial password (shown once): {password}")
    return 0


def cmd_backup(args) -> int:
    h, creds, conn = _open(args)
    manifest = admin.backup(conn, Path(args.out) if args.out else h / "backups")
    print(json.dumps(manifest, indent=2))
    return 0


def cmd_verify_backup(args) -> int:
    result = admin.verify(args.file)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def cmd_restore(args) -> int:
    h = home(args)
    result = admin.restore(args.file, db_path(h))
    print(json.dumps(result, indent=2))
    return 0


def cmd_retention(args) -> int:
    h, creds, conn = _open(args)
    print(json.dumps(admin.retention(conn, creds["workspace_id"], dry_run=not args.apply, actor="cli"), indent=2))
    return 0


def cmd_migrate(args) -> int:
    h = home(args)
    conn = store.connect(db_path(h))
    print(f"Schema version {max(store.applied_migrations(conn))} (this build expects {store.SCHEMA_VERSION}).")
    return 0


def run_golden_contract() -> list[tuple[str, bool, str]]:
    """Replay the golden fixture into a throwaway database and compare against expected.json."""
    exp = json.loads((GOLDEN / "expected.json").read_text())
    conn = store.connect(":memory:")
    ws = workspace.create_workspace(conn, "golden", retain_names=True)["workspace_id"]
    checks: list[tuple[str, bool, str]] = []

    def check(name, actual, expected):
        checks.append((name, actual == expected, f"expected {expected!r}, got {actual!r}"))

    p1 = ingest.import_directory(conn, ws, GOLDEN / "part1")
    detect.refresh(conn, ws)
    e1 = exp["part1"]
    for key in ("lines", "accepted", "rejected", "rejection_codes", "unknown_fields"):
        check(f"part1 {key}", p1[key], e1[key])
    lo, hi = analysis.data_range(conn, ws)
    wins = {w["bucket_start"]: w for w in analysis.windows(conn, ws, lo, hi)}
    for bucket, want in e1["windows"].items():
        got = {k: wins.get(bucket, {}).get(k) for k in want}
        check(f"window {bucket[11:16]}", got, want)
    dets = {d["facts"].get("signature_id"): d for d in casework.list_detections(conn, ws)}
    for sid, want in e1["detections"].items():
        d = casework.detection_detail(conn, ws, dets[int(sid)]["id"])
        roles = [e["role"] for e in d["evidence"]]
        confs = {e["confidence"] for e in d["evidence"] if e["role"] == "connection"}
        got = {"alerts": roles.count("alert"), "flow_links": roles.count("flow"),
               "connection_links": roles.count("connection"), "connection_confidence": confs.pop() if len(confs) == 1 else sorted(confs),
               "severity": d["severity"]}
        check(f"detection {sid}", got, want)

    ingest.import_directory(conn, ws, GOLDEN / "part2")
    detect.refresh(conn, ws)
    e2 = exp["part2_late"]
    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    check("late import events total", total, e2["events_total"])
    lo, hi = analysis.data_range(conn, ws)
    wins = {w["bucket_start"]: w for w in analysis.windows(conn, ws, lo, hi)}
    w = wins["2026-03-02T10:00:00Z"]
    check("late record revises 10:00 window", {k: w[k] for k in e2["window_10_00"]}, e2["window_10_00"])
    check("10:03 coverage", wins["2026-03-02T10:03:00Z"]["coverage"], e2["window_10_03_coverage"])
    d = casework.detection_detail(conn, ws, dets[9000001]["id"])
    conf = {e["confidence"] for e in d["evidence"] if e["role"] == "connection"}
    check("detection 9000001 after late evidence",
          {"revision": d["revision"], "connection_links": sum(e["role"] == "connection" for e in d["evidence"]),
           "connection_confidence": conf.pop() if len(conf) == 1 else sorted(conf),
           "history_revisions": [x["revision"] for x in d["history"]]}, e2["detection_9000001"])

    again = ingest.import_directory(conn, ws, GOLDEN / "part1")
    total2 = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    check("replay leaves logical count unchanged", total2, exp["replay_part1"]["events_total_unchanged"])
    check("replay batches recognised as duplicates", again["last_replay_batches_unchanged"],
          exp["replay_part1"]["duplicate_batches"])

    dump = "\n".join(conn.iterdump())
    leaked = [s for s in exp["must_never_be_stored"] if s in dump]
    check("no payload, secret or certificate values stored", leaked, [])
    return checks


def cmd_check_fixture(args) -> int:
    checks = run_golden_contract()
    for name, ok, msg in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"  ({msg})"))
    failed = sum(1 for _, ok, _ in checks if not ok)
    print(f"\nGolden fixture contract: {len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netsentinel", description="NetSentinel: passive, coverage-aware "
                                     "network observability over synthetic or authorized telemetry.")
    parser.add_argument("--home", help="workspace directory (default: $NETSENTINEL_HOME or ./.netsentinel)")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    def scen_args(p):
        p.add_argument("--hours", type=float, default=4.0)
        p.add_argument("--hosts", type=int, default=16)
        p.add_argument("--seed", type=int, default=27)

    p = sub.add_parser("init", help="create a workspace with a synthetic-only scope and an admin user")
    p.add_argument("--name", default="Home lab (synthetic)")
    p.add_argument("--withhold-names", action="store_true", help="do not retain DNS/TLS names")
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser("import", help="import Zeek JSON / Suricata EVE files from a directory")
    p.add_argument("directory")
    p.add_argument("--rerun", action="store_true", help="import as a new dataset even if identical")
    p.set_defaults(fn=cmd_import)
    p = sub.add_parser("generate", help="write the seeded office scenario (logs + labels.json)")
    p.add_argument("out")
    scen_args(p)
    p.set_defaults(fn=cmd_generate)
    p = sub.add_parser("demo", help="end-to-end demo: scope, scenario, import, models, evaluation, casework")
    scen_args(p)
    p.add_argument("--lab", action="store_true", help="use the small 20-minute lab fixture instead")
    p.add_argument("--if-empty", action="store_true", help="skip if the workspace already holds events")
    p.set_defaults(fn=cmd_demo)
    p = sub.add_parser("serve", help="run the API and web console")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8027)
    p.add_argument("--allow-remote", action="store_true", help="allow a non-loopback bind (use TLS in front)")
    p.set_defaults(fn=cmd_serve)
    p = sub.add_parser("replay", help="send a log directory to a running server as the replay sensor")
    p.add_argument("directory")
    p.add_argument("--url", default="http://127.0.0.1:8027")
    p.add_argument("--token")
    p.set_defaults(fn=cmd_replay)
    p = sub.add_parser("collect", help="tail a log directory and ship batches through a durable spool")
    p.add_argument("--dir", required=True, help="directory with Zeek JSON / EVE files")
    p.add_argument("--server", default="http://127.0.0.1:8027")
    p.add_argument("--spool", default=".netsentinel-collector/spool.db")
    p.add_argument("--enroll", metavar="CODE", help="exchange a one-use enrollment code for a sensor token")
    p.add_argument("--once", action="store_true", help="scan, send and heartbeat once, then exit")
    p.add_argument("--loop", action="store_true", help="keep running after --enroll")
    p.add_argument("--interval", type=float, default=2.0)
    p.set_defaults(fn=cmd_collect)
    p = sub.add_parser("eval", help="run the labelled evaluation and write the report and charts")
    scen_args(p)
    p.add_argument("--out", help="directory for eval-report.{json,md} and SVG charts")
    p.add_argument("--strict", action="store_true", help="exit 1 unless every labelled incident is caught")
    p.set_defaults(fn=cmd_eval)
    p = sub.add_parser("train", help="train a candidate Isolation Forest model")
    p.add_argument("--seed", type=int, default=27)
    p.set_defaults(fn=cmd_train)
    sub.add_parser("models", help="list models (* = active)").set_defaults(fn=cmd_models)
    p = sub.add_parser("promote", help="promote a candidate model and rescore")
    p.add_argument("model_id")
    p.set_defaults(fn=cmd_promote)
    sub.add_parser("rollback", help="reactivate the previously active model").set_defaults(fn=cmd_rollback)
    sub.add_parser("status", help="workspace counts, quota and worker state").set_defaults(fn=cmd_status)
    p = sub.add_parser("create-user", help="add a console user with a generated password")
    p.add_argument("username")
    p.add_argument("--role", default="viewer", choices=["viewer", "operator", "admin"])
    p.set_defaults(fn=cmd_create_user)
    p = sub.add_parser("backup", help="online backup with a checksum manifest")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_backup)
    p = sub.add_parser("verify-backup", help="check a backup's checksum, integrity and row counts")
    p.add_argument("file")
    p.set_defaults(fn=cmd_verify_backup)
    p = sub.add_parser("restore", help="verify a backup and atomically replace the workspace database")
    p.add_argument("file")
    p.set_defaults(fn=cmd_restore)
    p = sub.add_parser("retention", help="purge events older than the retention window (dry run by default)")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(fn=cmd_retention)
    sub.add_parser("migrate", help="apply schema migrations and print the version").set_defaults(fn=cmd_migrate)
    sub.add_parser("check-fixture", help="run the golden fixture contract").set_defaults(fn=cmd_check_fixture)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (models.ModelError, admin.BackupError, ValueError, LookupError, RuntimeError, workspace.AuthError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
