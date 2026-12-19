import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentinel import store, workspace  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def conn():
    c = store.connect(":memory:")
    yield c
    c.close()


@pytest.fixture
def ws(conn):
    return workspace.create_workspace(conn, "test", retain_names=True)


OFFICE = {"hours": 3.0, "hosts": 12, "seed": 27}


@pytest.fixture(scope="session")
def office(tmp_path_factory):
    """One imported, featured, modelled office scenario shared by read-only tests."""
    from netsentinel import detect, ingest, models, pipeline, scenarios

    root = tmp_path_factory.mktemp("office")
    data = root / "data"
    scen = scenarios.generate(data, **OFFICE)
    c = store.connect(root / "ns.db")
    creds = workspace.create_workspace(c, "office", retain_names=True)
    ws_id = creds["workspace_id"]
    summary = ingest.import_directory(c, ws_id, data, label="office")
    pipeline.run(c, ws_id)
    model = models.train(c, ws_id, seed=27, actor="test")
    models.promote(c, ws_id, model["id"], actor="test")
    detect.refresh(c, ws_id)
    yield {"conn": c, "ws": ws_id, "creds": creds, "data": data, "scenario": scen, "labels": scen.labels(),
           "summary": summary, "model": model, "root": root}
    c.close()


@pytest.fixture
def office_copy(office, tmp_path):
    """A private copy of the office database for tests that change models, reviews or retention."""
    path = tmp_path / "copy.db"
    dst = store.connect(path)
    office["conn"].backup(dst)
    yield {**office, "conn": dst, "path": path}
    dst.close()
