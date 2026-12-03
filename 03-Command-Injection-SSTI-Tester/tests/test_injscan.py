import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from injscan import cli, config, crawler, payloads, report, scanner  # noqa: E402
from injscan.client import Client, OutOfScope  # noqa: E402
from lab.app import fake_shell, make_server  # noqa: E402

PORT = 5713
BASE = "http://127.0.0.1:%d" % PORT


@pytest.fixture(scope="module")
def lab():
    srv = make_server(PORT)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield
    srv.shutdown()


@pytest.fixture(scope="module")
def cfg():
    c = config.load()
    c["time_based"].update(sleep_seconds=1, min_extra=0.7)  # faster tests
    return c


@pytest.fixture(scope="module")
def result(lab, cfg):
    return scanner.run(Client(BASE), cfg)


def find(result, path, kind):
    return [f for f in result["findings"] if f["path"] == path and f["type"] == kind]


def test_fake_shell_never_runs_real_commands():
    assert fake_shell("ping -c 1 a.lab; cat /etc/passwd").endswith("sh: 1: cat: not found")
    assert fake_shell("echo AB''CD") == "ABCD"
    assert fake_shell("echo $(whoami)") == "www-data"


def test_refuses_non_localhost():
    with pytest.raises(OutOfScope):
        Client("http://example.com")


def test_crawler_finds_query_and_form_points(lab):
    points, pages = crawler.crawl(Client(BASE))
    keys = {(p["method"], p["path"], p["param"]) for p in points}
    assert ("GET", "/tools/ping", "host") in keys
    assert ("POST", "/newsletter/preview", "title") in keys
    assert len(points) == 7


def test_reflected_cmdi_on_ping(result):
    f = find(result, "/tools/ping", "cmdi_reflected")
    assert f and f[0]["severity"] == "Critical" and f[0]["cwe"] == "CWE-78"


def test_blind_cmdi_bypasses_filter(result):
    f = find(result, "/tools/dns", "cmdi_blind")
    assert f and f[0]["separator"] in ("newline", "subshell", "backtick")
    assert "(bypassed)" in find(result, "/tools/dns", "filter_seen")[0]["evidence"]


def test_ssti_and_engine(result):
    for path in ("/greet", "/newsletter/preview"):
        f = find(result, path, "ssti")
        assert f and f[0]["engine"] == "Jinja2" and f[0]["owasp"].startswith("A03")


def test_issue_field_is_not_ssti(result):
    assert not [f for f in result["findings"] if f["param"] == "issue" and f["type"] == "ssti"]


def test_safe_endpoints_clean(result):
    for path in ("/tools/safe-ping", "/greet-safe"):
        bad = [f for f in result["findings"] if f["path"] == path and f["severity"] != "Info"]
        assert bad == []


def test_score_and_counts(result):
    assert result["risk_score"] == 100
    assert result["counts"]["Critical"] == 2 and result["counts"]["High"] == 2


def test_echo_payload_not_fooled_by_reflection():
    p = payloads.echo_payloads("x")[0]
    assert p["expect"] not in p["value"]


def test_reports(result):
    assert json.loads(report.to_json(result))["risk_score"] == result["risk_score"]
    h = report.to_html(result)
    assert "WSTG-INPV-12" in h and "Lab use only" in h
    assert "cmdi_reflected" in report.text(result)


def test_cli(lab, tmp_path):
    assert cli.main([BASE, "--no-time", "--only", "ssti", "-o", str(tmp_path)]) == 1
    assert (tmp_path / "report.html").exists()
    assert cli.main(["http://example.com"]) == 2
