import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from authscan import checks, cli, config, scanner  # noqa: E402
from authscan.client import Client, OutOfScope  # noqa: E402
from lab.app import make_server, reset_state  # noqa: E402

PORT = 5714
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
        Client("http://10.0.0.5:5000")


def test_vulnerable_profile_finds_all_seven(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "vulnerable")
    assert kinds(res) == {"user_enumeration", "weak_cookie_flags", "predictable_session", "session_fixation",
                          "logout_not_invalidated", "no_lockout", "predictable_reset_token"}
    assert res["grade"] == "F"


def test_fixed_profile_is_clean(cfg):
    res = scanner.run(Client(BASE, "/fixed"), cfg, "fixed")
    assert res["findings"] == [] and res["grade"] == "A"


def test_sequential_ids_called_out(cfg):
    f = checks.check_session_ids(Client(BASE, ""), cfg)
    assert f and "sequential" in f[0]["title"]


def test_mapping_fields_present(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    for f in res["findings"]:
        assert f["owasp"].startswith("A07") and f["cwe"].startswith("CWE-") and f["fix"]


def test_entropy_estimate_orders_random_above_sequential():
    seq = ["sess-%d" % i for i in range(1001, 1013)]
    import secrets
    rnd = [secrets.token_urlsafe(32) for _ in range(12)]
    assert checks.entropy_bits(rnd) > checks.entropy_bits(seq) * 5


def test_lockout_only_on_fixed(cfg):
    assert checks.check_lockout(Client(BASE, "/fixed"), cfg) == []
    reset_state()
    assert checks.check_lockout(Client(BASE, ""), cfg)


def test_cli_exit_codes_and_reports(lab, tmp_path):
    reset_state()
    assert cli.main([BASE, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert {d["target"] for d in data} == {"vulnerable", "fixed"}
    assert "Broken Authentication" in open(tmp_path / "report.html").read()
    reset_state()
    assert cli.main([BASE, "-p", "fixed", "-o", str(tmp_path)]) == 0
    assert cli.main(["http://192.0.2.1:80", "-o", str(tmp_path)]) == 2
