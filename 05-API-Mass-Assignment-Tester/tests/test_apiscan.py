import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from apiscan import cli, config, scanner  # noqa: E402
from apiscan.client import Client, OutOfScope  # noqa: E402
from lab.app import make_server, reset_state  # noqa: E402

PORT = 5715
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


def kinds(res):
    return {f["type"] for f in res["findings"]}


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://example.com")
    with pytest.raises(OutOfScope):
        Client("http://192.168.1.10:5000")


def test_vulnerable_finds_all(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "vulnerable")
    assert kinds(res) == {"mass_assignment_privilege", "mass_assignment_value", "excessive_data_exposure",
                          "hidden_field_in_spec", "update_ignores_ownership"}
    assert res["grade"] == "F"


def test_fixed_is_clean(cfg):
    res = scanner.run(Client(BASE, "/fixed"), cfg, "fixed")
    assert res["findings"] == [] and res["grade"] == "A"


def test_privilege_really_stuck_in_lab(cfg):
    c = Client(BASE, "")
    c.send("POST", "/api/register", {"username": "zz", "password": "p", "role": "admin"})
    tok = c.send("POST", "/api/login", {"username": "zz", "password": "p"}).json()["token"]
    assert c.send("GET", "/api/me", token=tok).json()["role"] == "admin"


def test_fixed_register_drops_role(cfg):
    c = Client(BASE, "/fixed")
    c.send("POST", "/api/register", {"username": "zy", "password": "p", "role": "admin"})
    tok = c.send("POST", "/api/login", {"username": "zy", "password": "p"}).json()["token"]
    assert c.send("GET", "/api/me", token=tok).json()["role"] == "user"


def test_fixed_users_hide_hashes(cfg):
    c = Client(BASE, "/fixed")
    c.send("POST", "/api/register", {"username": "zx", "password": "p"})
    tok = c.send("POST", "/api/login", {"username": "zx", "password": "p"}).json()["token"]
    for u in c.send("GET", "/api/users", token=tok).json():
        assert "password_hash" not in u


def test_severity_and_mapping(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    assert res["findings"][0]["severity"] == "critical"
    assert all(f["cwe"].startswith("CWE-") and f["api"].startswith("API") for f in res["findings"])


def test_cli_and_reports(cfg, tmp_path):
    assert cli.main([BASE, "-o", str(tmp_path)]) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert [r["target"] for r in d] == ["vulnerable", "fixed"]
    assert (tmp_path / "report.html").exists()


def test_cli_refuses_remote(tmp_path):
    assert cli.main(["http://example.com", "-o", str(tmp_path)]) == 2
