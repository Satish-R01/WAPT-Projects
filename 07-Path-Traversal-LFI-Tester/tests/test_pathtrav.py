import json
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server, reset_state  # noqa: E402
from pathtrav import checks, cli, config, payloads, scanner  # noqa: E402
from pathtrav.client import Client, OutOfScope  # noqa: E402

PORT = 5717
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


def by_ep(res):
    return {f["endpoint"]: f["technique"] for f in res["findings"] if f["file"] == "etc/passwd" or f["technique"] == "zip_slip"}


def test_vulnerable_finds_each_technique(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    assert by_ep(res) == {"/download": "plain", "/docs": "nested", "/img": "double", "/report": "absolute",
                          "/page": "nullbyte", "/api/import": "zip_slip"}
    assert res["grade"] == "F" and res["risk_score"] == 100


def test_secret_file_also_read(cfg):
    res = scanner.run(Client(BASE, ""), cfg, "v")
    assert any(f["file"] == "app/secrets/.env" and f["severity"] == "critical" for f in res["findings"])


def test_fixed_is_clean(cfg):
    res = scanner.run(Client(BASE, "/fixed"), cfg, "fixed")
    assert res["findings"] == [] and res["grade"] == "A"


def test_fixed_still_serves_legal_files(cfg):
    c = Client(BASE, "/fixed")
    assert c.get_param("/download", "name", "readme.txt").status == 200


def test_zip_slip_really_wrote_outside(cfg):
    checks.zip_slip(Client(BASE, ""), cfg)
    r = Client(BASE, "").send("GET", "/public/zipslip-proof.txt")
    assert "LAB-WRITE-PROOF" in r.body


def test_payload_builder():
    assert payloads.build("plain", "{up}{file}", "etc/passwd", 2) == "../../etc/passwd"
    assert payloads.build("double", "{up_dbl}{file}", "x", 1) == "%252e%252e%252fx"
    assert payloads.build("nested", "{up_nested}{file}", "x", 1) == "....//x"


def test_ladder_simplest_first(cfg):
    first = next(iter(payloads.ladder(cfg, "etc/passwd")))
    assert first[0] == "plain" and first[1] == 1


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://192.0.2.10:5007")
    with pytest.raises(OutOfScope):
        Client("https://example.com")


def test_cli_refuses_and_reports(lab, tmp_path):
    assert cli.main(["http://203.0.113.9:5007", "-o", str(tmp_path)]) == 2
    reset_state()
    assert cli.main([BASE, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert {d["target"] for d in data} == {"vulnerable", "fixed"}
    assert (tmp_path / "report.html").exists() and (tmp_path / "findings.csv").exists()
    assert not any(d["findings"] for d in data if d["target"] == "fixed")


def test_mapping_has_owasp_and_cwe(cfg):
    for k, m in cfg["mapping"].items():
        assert m["owasp"].startswith("A01") and m["cwe"].startswith("CWE-")
