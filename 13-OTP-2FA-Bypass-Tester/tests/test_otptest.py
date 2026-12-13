import os
import sys
import threading
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server  # noqa: E402
from otptest import cli, config, scanner  # noqa: E402
from otptest.checks import Lab, run_check, OWASP  # noqa: E402
from otptest.client import Client, OutOfScope  # noqa: E402

PORT = 5751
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


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://example.com")
    with pytest.raises(OutOfScope):
        Client("http://10.0.0.5:5750")


def test_cli_refuses_non_loopback():
    assert cli.main(["-b", "http://203.0.113.9"]) == 3


@pytest.mark.parametrize("rid", list(OWASP))
def test_vulnerable_path_detected(rid, cfg):
    vuln, ev = run_check(rid, Lab(Client(BASE), "/v", cfg))
    assert vuln, ev


@pytest.mark.parametrize("rid", list(OWASP))
def test_fixed_path_clean(rid, cfg):
    vuln, ev = run_check(rid, Lab(Client(BASE), "/f", cfg))
    assert not vuln, ev


def test_scan_grades(cfg):
    cl = Client(BASE)
    assert scanner.scan(cl, "/v", cfg)["grade"] == "F"
    assert scanner.scan(cl, "/f", cfg)["grade"] == "A"


def test_evidence_mentions_status(cfg):
    _, ev = run_check("OTP02", Lab(Client(BASE), "/v", cfg))
    assert "12 wrong tries" in ev


def test_cli_exit_and_reports(cfg, tmp_path):
    rc = cli.main(["-b", BASE, "-o", str(tmp_path)])
    assert rc == 1
    assert (tmp_path / "report.json").exists() and (tmp_path / "report.html").exists()


def test_cli_unreachable():
    assert cli.main(["-b", "http://127.0.0.1:5799"]) == 4
