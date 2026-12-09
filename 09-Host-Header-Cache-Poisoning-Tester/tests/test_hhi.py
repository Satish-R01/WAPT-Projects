import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server  # noqa: E402
from hhi import cli, config, scanner  # noqa: E402
from hhi.client import Client, OutOfScope  # noqa: E402

PORT = 5719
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
    with pytest.raises(OutOfScope):
        Client("http://203.0.113.5:80")
    with pytest.raises(OutOfScope):
        Client("http://example.com")


def test_vulnerable_lab_all_kinds(cfg):
    res = scanner.scan(cfg)
    assert kinds(res) == {"reset", "cache", "reflect", "redirect", "vhost"}
    assert res["risk_score"] == 100


def test_reset_poisoning_proven_with_canary(cfg):
    res = scanner.scan(cfg)
    ev = [f for f in res["findings"] if f["kind"] == "reset"]
    assert ev and all("evil.test" in f["evidence"] for f in ev)
    assert {f["probe"] for f in ev} >= {"Host header", "X-Forwarded-Host header"}


def test_cache_poisoning_needs_hit(cfg):
    res = scanner.scan(cfg)
    c = [f for f in res["findings"] if f["kind"] == "cache"]
    assert c and "X-Cache: HIT" in c[0]["evidence"]


def test_fixed_lab_is_clean(cfg):
    res = scanner.scan(cfg, "/fixed")
    assert res["findings"] == [] and res["risk_score"] == 0


def test_vhost_bypass_only_vulnerable(cfg):
    cl = Client(BASE)
    assert cl.send("GET", "/admin").status == 403
    assert cl.send("GET", "/admin", {"Host": "admin.internal"}).status == 200
    assert Client(BASE, "/fixed").send("GET", "/admin", {"Host": "admin.internal"}).status == 403


def test_cli_exit_codes_and_reports(cfg, tmp_path):
    assert cli.main(["--base", BASE, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert data["findings"] and (tmp_path / "report.html").exists()
    assert cli.main(["--base", BASE, "--fixed", "-o", str(tmp_path)]) == 0
    assert cli.main(["--base", "http://203.0.113.5"]) == 2
