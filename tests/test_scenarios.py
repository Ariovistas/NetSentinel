import ipaddress
import json

from netsentinel import scenarios


def test_generation_is_deterministic(tmp_path):
    a = scenarios.generate(tmp_path / "a", hours=1, hosts=12, seed=5)
    b = scenarios.generate(tmp_path / "b", hours=1, hosts=12, seed=5)
    for name in ("conn.log", "dns.log", "ssl.log", "eve.json", "capture_loss.log", "labels.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert a.counts == b.counts


def test_different_seed_changes_traffic(tmp_path):
    scenarios.generate(tmp_path / "a", hours=1, hosts=12, seed=5)
    scenarios.generate(tmp_path / "b", hours=1, hosts=12, seed=6)
    assert (tmp_path / "a" / "conn.log").read_bytes() != (tmp_path / "b" / "conn.log").read_bytes()


def test_labels_describe_every_incident(office):
    labels = office["labels"]
    assert labels["schema"] == "ns.labels.v1" and labels["seed"] == 27
    names = {i["label"] for i in labels["incidents"]}
    assert {"beacon", "port_scan", "dns_tunnel", "dga_nxdomain", "exfil_upload", "legacy_tls"} <= names
    assert any(not i["malicious"] for i in labels["incidents"])
    assert len(labels["coverage"]["degraded"]) == 4 and len(labels["coverage"]["no_data"]) == 3
    assert json.loads((office["data"] / "labels.json").read_text()) == labels


def test_only_documentation_addresses_are_used(office):
    nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for line in (office["data"] / "conn.log").read_text().splitlines()[:3000]:
        row = json.loads(line)
        for ip in (row["id.orig_h"], row["id.resp_h"]):
            assert any(ipaddress.ip_address(ip) in n for n in nets), ip


def test_names_use_reserved_test_domains(office):
    for line in (office["data"] / "dns.log").read_text().splitlines():
        q = json.loads(line)["query"]
        assert q.endswith(".test"), q


def test_counts_match_files(office):
    for name, n in office["scenario"].counts.items():
        assert len((office["data"] / name).read_text().splitlines()) == n


def test_load_labels(office):
    assert scenarios.load_labels(office["data"]) == office["labels"]
