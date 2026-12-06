import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server, reset_state  # noqa: E402
from racetest import checks, cli, config, scanner  # noqa: E402
from racetest.client import Client, OutOfScope  # noqa: E402

PORT = 5716
BASE = "http://127.0.0.1:%d" % PORT


@pytest.fixture(scope="module")
def lab():
    srv = make_server(PORT)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield
    srv.shutdown()


@pytest.fixture()
def cfg(lab):
    reset_state()
    return config.load()


def ids(res):
    return {f["id"] for f in res["findings"]}


def test_vulnerable_has_all_six(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    assert ids(res) == {"coupon_race", "double_spend", "negative_transfer", "price_tampering", "negative_quantity", "workflow_skip"}
    assert res["grade"] == "F" and res["risk_score"] == 100


def test_fixed_has_none(cfg):
    res = scanner.run(Client(BASE, "/fixed"), cfg, "f")
    assert res["findings"] == [] and res["grade"] == "A"


def test_coupon_evidence_is_measured(cfg):
    c = Client(BASE, "")
    f = checks.coupon_race(c, cfg, checks.prepare(c, cfg))[0]
    assert "parallel requests accepted" in f["evidence"]


def test_single_coupon_use_is_normal(cfg):
    c = Client(BASE, "")
    tok = checks.prepare(c, cfg)["attacker"]
    assert c.send("POST", "/api/coupon/redeem", {"code": "WELCOME10"}, tok).status == 200
    assert c.send("POST", "/api/coupon/redeem", {"code": "WELCOME10"}, tok).status == 409


def test_fixed_money_never_created(cfg):
    c = Client(BASE, "/fixed")
    ctx = checks.prepare(c, cfg)
    c.burst("POST", "/api/transfer", {"to": "bob", "amount": 100}, ctx["attacker"], 12)
    assert checks._bal(c, cfg, ctx["attacker"]) + checks._bal(c, cfg, ctx["victim"]) == 200


def test_burst_returns_all_responses(cfg):
    c = Client(BASE, "")
    rs = c.burst("GET", "/api/me", None, checks.prepare(c, cfg)["attacker"], 8)
    assert len(rs) == 8 and all(r.status == 200 for r in rs)


def test_mapping_present(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    assert all(f["owasp"].startswith("A0") and f["cwe"].startswith("CWE-") for f in res["findings"])
    assert res["findings"][0]["severity"] == "critical"


def test_cli_and_reports(cfg, tmp_path):
    assert cli.main([BASE, "-o", str(tmp_path)]) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert [r["target"] for r in d] == ["vulnerable", "fixed"]
    assert (tmp_path / "report.html").exists()


def test_cli_refuses_remote(tmp_path):
    assert cli.main(["http://example.com", "-o", str(tmp_path)]) == 2
    with pytest.raises(OutOfScope):
        Client("http://10.0.0.5:80")
