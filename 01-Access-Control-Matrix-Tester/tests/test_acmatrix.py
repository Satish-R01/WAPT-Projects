import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from acmatrix import checks, cli, policy as pol, report, scanner
from acmatrix.client import Client, OutOfScope
from lab.app import make_server

POLICY = os.path.join(os.path.dirname(__file__), "..", "samples", "policy.json")
CREDS = {"user": ("alice", "alice123"), "bob": ("bob", "bob123"),
         "manager": ("carol", "carol123"), "admin": ("admin", "admin123")}


@pytest.fixture(scope="module")
def lab():
    srv = make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_port
    srv.shutdown()


@pytest.fixture(scope="module")
def result(lab):
    return scanner.run(Client(lab), pol.load(POLICY), CREDS)


def has(result, kind, path, role=None):
    return any(f["type"] == kind and f["path"] == path and (role is None or f["role"] == role)
               for f in result["findings"])


def test_login_works(lab):
    assert Client(lab).login("alice", "alice123")


def test_login_bad_password(lab):
    assert Client(lab).login("alice", "wrong") is None


def test_missing_auth_found(result):
    assert has(result, "MISSING_AUTH", "/admin/export", "anonymous")


def test_vertical_escalation_found(result):
    assert has(result, "VERTICAL", "/admin/users", "user")


def test_horizontal_idor_found(result):
    assert has(result, "HORIZONTAL", "/api/orders/3", "user")
    assert has(result, "HORIZONTAL", "/api/orders/1", "bob")


def test_method_tampering_found(result):
    assert has(result, "METHOD_TAMPERING", "/admin/cache")


def test_crawler_finds_undocumented(result):
    assert has(result, "UNDOCUMENTED", "/admin/export")


def test_fixed_audit_has_no_finding(result):
    assert not any(f["path"] == "/admin/audit" and f["severity"] != "Info" for f in result["findings"])


def test_fixed_profiles_no_finding(result):
    assert not any(f["path"].startswith("/api/profiles") for f in result["findings"])


def test_fixed_reports_no_finding(result):
    assert not any(f["path"] == "/api/reports" for f in result["findings"])


def test_public_endpoint_no_finding(result):
    assert not any(f["path"] == "/public/health" for f in result["findings"])


def test_severity_and_mapping_present(result):
    for f in result["findings"]:
        assert f["severity"] in ("Critical", "High", "Medium", "Low", "Info")
        assert f["owasp"].startswith("A0") and f["wstg"].startswith("WSTG-")


def test_sorted_by_severity(result):
    assert result["findings"][0]["severity"] == "Critical"


def test_scope_blocks_requests(lab):
    c = Client(lab, scope=["/api"])
    with pytest.raises(OutOfScope):
        c.request("GET", "/admin/users")


def test_rate_limit_delay(lab):
    import time
    c = Client(lab, delay=0.05)
    t = time.time()
    for _ in range(4):
        c.request("GET", "/public/health")
    assert time.time() - t >= 0.14


def test_reports_written(result, tmp_path):
    report.write_json(result, "http://127.0.0.1", str(tmp_path / "r.json"))
    report.write_html(result, "http://127.0.0.1", str(tmp_path / "r.html"))
    assert "Satish R" in (tmp_path / "r.html").read_text()
    assert json.load(open(tmp_path / "r.json"))["findings"]


def test_cli_refuses_remote_target():
    assert cli.main(["--target", "http://example.com", "--policy", POLICY, "--cred", "a=b:c"]) == 2


def test_cli_runs(lab, tmp_path, capsys):
    rc = cli.main(["--target", lab, "--policy", POLICY, "--scope", "/", "--json", str(tmp_path / "o.json"),
                   "--cred", "user=alice:alice123", "--cred", "bob=bob:bob123",
                   "--cred", "manager=carol:carol123", "--cred", "admin=admin:admin123"])
    assert rc == 0 and "Total:" in capsys.readouterr().out
