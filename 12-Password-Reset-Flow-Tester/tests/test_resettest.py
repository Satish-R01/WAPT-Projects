import os
import sys
import threading
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server  # noqa: E402
from resettest import cli, config, scanner  # noqa: E402
from resettest.checks import Lab, run_check, OWASP  # noqa: E402
from resettest.client import Client, OutOfScope  # noqa: E402

PORT = 5741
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


def L(cfg, p):
    return Lab(Client(BASE), p, cfg)


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://203.0.113.5:80")


@pytest.mark.parametrize("rid", list(OWASP))
def test_each_check_vulnerable_on_v(cfg, rid):
    assert run_check(rid, L(cfg, "/v"))[0] is True


@pytest.mark.parametrize("rid", list(OWASP))
def test_each_check_ok_on_fixed(cfg, rid):
    assert run_check(rid, L(cfg, "/f"))[0] is False


def test_scan_grades(cfg):
    v = scanner.scan(Client(BASE), "/v", cfg)
    f = scanner.scan(Client(BASE), "/f", cfg)
    assert v["grade"] == "F" and f["grade"] == "A" and f["risk"] == 0


def test_cli_exit_and_reports(cfg, tmp_path):
    assert cli.main(["-b", BASE, "-o", str(tmp_path)]) == 1
    assert (tmp_path / "report.html").exists() and (tmp_path / "report.json").exists()


def test_cli_refuses_remote(tmp_path):
    assert cli.main(["-b", "http://198.51.100.7:5740", "-o", str(tmp_path)]) == 3
