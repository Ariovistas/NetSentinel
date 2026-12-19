"""Command line: init, generate, demo, eval, backup round trip, users and guards."""

import json

import pytest

from netsentinel import cli


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


@pytest.fixture(scope="module")
def demo_home(tmp_path_factory):
    home = tmp_path_factory.mktemp("home")
    assert cli.main(["--home", str(home), "demo", "--hours", "2", "--hosts", "12", "--seed", "4"]) == 0
    return home


def test_init_writes_private_credentials(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_ADMIN_PASSWORD", "test-only-password-123")
    code, out = run(capsys, "--home", str(tmp_path), "init")
    assert code == 0
    creds = tmp_path / "credentials.json"
    assert oct(creds.stat().st_mode & 0o777) == "0o600"
    data = json.loads(creds.read_text())
    assert data["console_user"] == "admin" and data["admin_token"].startswith("nsa_")
    assert "test-only-password-123" not in out


def test_demo_runs_every_step(demo_home):
    assert (demo_home / "backups").is_dir() and any((demo_home / "backups").glob("*.manifest.json"))
    assert any((demo_home / "exports").iterdir())


def test_demo_if_empty_skips(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "demo", "--if-empty")
    assert code == 0 and "skip" in out.lower()


def test_status_and_models(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "status")
    assert code == 0 and "events" in out
    code, out = run(capsys, "--home", str(demo_home), "models")
    assert code == 0 and "*" in out


def test_backup_verify_restore_round_trip(demo_home, capsys, tmp_path):
    code, out = run(capsys, "--home", str(demo_home), "backup", "--out", str(tmp_path))
    assert code == 0
    db = next(tmp_path.glob("netsentinel-*.db"))
    code, out = run(capsys, "--home", str(demo_home), "verify-backup", str(db))
    assert code == 0 and "ok" in out.lower()
    code, out = run(capsys, "--home", str(demo_home), "restore", str(db))
    assert code == 0


def test_verify_missing_backup_is_an_error(demo_home, capsys, tmp_path):
    code, out = run(capsys, "--home", str(demo_home), "verify-backup", str(tmp_path / "missing.db"))
    assert code == 1 and out.startswith("error:")


def test_create_user_prints_password_once(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "create-user", "carol", "--role", "operator")
    assert code == 0 and "carol" in out
    code, out = run(capsys, "--home", str(demo_home), "create-user", "carol")
    assert code == 1 and "taken" in out


def test_train_and_promote_from_cli(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "train", "--seed", "8")
    assert code == 0 and "artifact_sha256" in out
    model_id = out.split("netsentinel promote ")[1].split("`")[0]
    code, out = run(capsys, "--home", str(demo_home), "promote", model_id)
    assert code == 0
    code, out = run(capsys, "--home", str(demo_home), "rollback")
    assert code == 0


def test_retention_dry_run(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "retention")
    assert code == 0 and "dry" in out.lower()


def test_rollback_without_history_is_an_error(tmp_path, capsys):
    assert cli.main(["--home", str(tmp_path), "demo", "--lab"]) == 0
    code, out = run(capsys, "--home", str(tmp_path), "rollback")
    assert code == 1 and "no earlier model" in out


def test_migrate_reports_version(demo_home, capsys):
    code, out = run(capsys, "--home", str(demo_home), "migrate")
    assert code == 0 and "2" in out


def test_generate_writes_logs_and_labels(tmp_path, capsys):
    code, _ = run(capsys, "generate", str(tmp_path / "scen"), "--hours", "1", "--hosts", "12")
    assert code == 0
    names = {p.name for p in (tmp_path / "scen").iterdir()}
    assert {"conn.log", "dns.log", "labels.json"} <= names


def test_eval_strict_writes_report(tmp_path, capsys):
    code, out = run(capsys, "eval", "--hours", "2", "--hosts", "12", "--out", str(tmp_path), "--strict")
    assert code == 0 and (tmp_path / "eval-report.md").exists()


def test_check_fixture(capsys):
    code, out = run(capsys, "check-fixture")
    assert code == 0 and "17/17" in out


def test_serve_refuses_remote_bind_without_flag(tmp_path, capsys):
    code, out = run(capsys, "--home", str(tmp_path), "serve", "--host", "0.0.0.0")
    assert code != 0 and "allow-remote" in out


def test_collect_without_enrollment_is_an_error(tmp_path, capsys):
    (tmp_path / "logs").mkdir()
    code, out = run(capsys, "collect", "--dir", str(tmp_path / "logs"), "--spool", str(tmp_path / "s.db"), "--once")
    assert code == 1 and "not enrolled" in out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as err:
        cli.main(["--version"])
    assert err.value.code == 0 and "1.0.0" in capsys.readouterr().out
