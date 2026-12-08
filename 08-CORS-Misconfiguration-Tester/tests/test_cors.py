import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server  # noqa: E402
from cors import cli, config, payloads, scanner  # noqa: E402
from cors.client import Client, OutOfScope  # noqa: E402

PORT = 5718
BASE = "http://127.0.0.1:%d" % PORT


@pytest.fixture(scope="module")
def lab():
    srv = make_server(PORT)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield
    srv.shutdown()


@pytest.fixture()
def cfg(lab):
    c = config.load()
    c["base"] = BASE
    return c


def by_ep(res):
    d = {}
    for f in res["findings"]:
        d.setdefault(f["endpoint"], []).append(f)
    return d


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://example.com")
    with pytest.raises(OutOfScope):
        Client("https://127.0.0.1")


def test_probes_built_from_trusted_origin(cfg):
    names = {p[0]: p[1] for p in payloads.probes(cfg)}
    assert names["prefix"] == "http://trusted.local.evil.test"
    assert names["suffix"] == "http://eviltrusted.local"
    assert names["null"] == "null"


def test_vulnerable_lab_findings(cfg):
    d = by_ep(scanner.scan(cfg))
    assert any(f["probe"] == "arbitrary" and f["severity"] == "critical" for f in d["/api/profile"])
    assert any(f["probe"] == "null" for f in d["/api/account"])
    assert any(f["probe"] == "prefix" for f in d["/api/orders"])
    assert any(f["probe"] == "suffix" for f in d["/api/billing"])
    assert any(f["probe"] == "subdomain-http" for f in d["/api/team"])
    assert d["/api/public"][0]["severity"] == "low"
    assert "/api/safe" not in d


def test_prefix_bypass_only_on_orders(cfg):
    d = by_ep(scanner.scan(cfg))
    assert not any(f["probe"] == "prefix" for f in d["/api/billing"])
    assert not any(f["probe"] == "suffix" for f in d["/api/orders"])


def test_preflight_note_on_reflection(cfg):
    d = by_ep(scanner.scan(cfg))
    assert "DELETE" in d["/api/profile"][0]["notes"]


def test_fixed_lab_clean_and_frontend_works(cfg):
    res = scanner.scan(cfg, "/fixed")
    assert [f for f in res["findings"] if f["endpoint"] != "/api/public"] == []
    assert all(v for p, v in res["front_end_allowed"].items() if p != "/api/public")


def test_risk_score_drops(cfg):
    assert scanner.scan(cfg)["risk_score"] > 80
    assert scanner.scan(cfg, "/fixed")["risk_score"] <= 5


def test_cli_exit_codes_and_reports(cfg, tmp_path):
    assert cli.main(["--base", BASE, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert data["findings"] and (tmp_path / "report.html").exists()
    assert cli.main(["--base", "http://example.com"]) == 2
