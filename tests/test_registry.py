"""The capability registry names real tests, three per capability, for C001 to C018."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "registry" / "capabilities.yaml").read_text()


def test_every_capability_is_listed_once():
    ids = re.findall(r"- id: (C\d{3})", TEXT)
    assert ids == [f"C{i:03d}" for i in range(1, 19)]


def test_each_capability_has_three_tests_that_exist():
    blocks = re.split(r"\n  - id: ", TEXT)[1:]
    for block in blocks:
        refs = re.findall(r"^\s+[ABC]: (tests/\S+)::(\w+)$", block, re.M)
        assert len(refs) == 3, block.splitlines()[0]
        for path, name in refs:
            source = (ROOT / path).read_text()
            assert re.search(rf"^def {name}\(", source, re.M), f"{path}::{name}"


def test_modules_exist():
    for mods in re.findall(r"modules: \[(.*?)\]", TEXT):
        for m in mods.split(","):
            assert (ROOT / "src" / "netsentinel" / m.strip()).exists(), m


def test_statuses_are_known():
    assert set(re.findall(r"status: (\w+)", TEXT)) <= {"implemented", "partial", "deferred"}
