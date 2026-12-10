import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server  # noqa: E402
from oauthtest import cli, config, scanner  # noqa: E402
from oauthtest.client import Client, OutOfScope  # noqa: E402

PORT = 5720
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


def kinds(res):
    return {f["kind"] for f in res["findings"]}


def test_refuses_non_loopback():
    for u in ("http://203.0.113.5:80", "http://example.com", "https://127.0.0.1"):
        with pytest.raises(OutOfScope):
            Client(u)


def test_vulnerable_lab_all_kinds_found(cfg):
    res = scanner.scan(cfg)
    assert kinds(res) == set(scanner.MAP)
    assert res["risk_score"] == 100


def test_fixed_lab_clean(cfg):
    res = scanner.scan(cfg, cfg["fixed_prefix"])
    assert res["findings"] == [] and res["risk_score"] == 0
    assert res["requests"] > 5


def test_redirect_bypass_evidence_points_at_evil_host(cfg):
    res = scanner.scan(cfg)
    ev = [f["evidence"] for f in res["findings"] if f["kind"] == "redirect_bypass"]
    assert any("evil.test" in e for e in ev)


def test_exact_registered_redirect_is_not_a_finding(cfg):
    res = scanner.scan(cfg, cfg["fixed_prefix"])
    assert "redirect_bypass" not in kinds(res)


def test_findings_have_mapping_and_fix(cfg):
    for f in scanner.scan(cfg)["findings"]:
        assert f["owasp"].startswith("A0") and f["cwe"].startswith("CWE-") and f["fix"] and f["evidence"]


def test_pkce_helper_is_s256():
    v, ch = scanner._pkce()
    assert len(ch) == 43 and "=" not in ch and v != ch


def test_cli_exit_codes_and_reports(cfg, tmp_path, capsys):
    assert cli.main(["--base", BASE, "-o", str(tmp_path)]) == 1
    assert cli.main(["--base", BASE, "--fixed", "-o", str(tmp_path / "f")]) == 0
    data = json.load(open(tmp_path / "report.json"))
    assert data["risk_score"] == 100 and (tmp_path / "report.html").exists()


def test_cli_rejects_remote_base(tmp_path):
    assert cli.main(["--base", "http://203.0.113.7:80", "-o", str(tmp_path)]) == 2
