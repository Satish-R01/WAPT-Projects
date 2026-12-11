import os
import sys
import threading
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab.app import make_server, parse, depth, count_aliases, GqlError  # noqa: E402
from gqltest import cli, config, scanner  # noqa: E402
from gqltest.client import Client, OutOfScope  # noqa: E402

PORT = 5731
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


def test_parser_alias_depth():
    f = parse("{ a: user(id: 1) { friends { id } } b: user(id: 2) { id } }")
    assert [x["alias"] for x in f] == ["a", "b"]
    assert depth(f) == 3 and count_aliases(f) == 5


def test_parser_error():
    with pytest.raises(GqlError):
        parse("{ user(id: 1 ")


def test_refuses_non_loopback():
    with pytest.raises(OutOfScope):
        Client("http://203.0.113.5")


def test_cli_refuses_external(capsys):
    assert cli.main(["-b", "http://example.com"]) == 3


def test_vulnerable_all_findings(cfg):
    s = scanner.scan(Client(BASE), "/graphql", cfg)
    assert all(r["vulnerable"] for r in s["results"]), [r["id"] for r in s["results"] if not r["vulnerable"]]
    assert s["grade"] == "F" and s["risk"] == 100


def test_fixed_clean(cfg):
    s = scanner.scan(Client(BASE), "/fixed/graphql", cfg)
    assert not [r["id"] for r in s["results"] if r["vulnerable"]]
    assert s["grade"] == "A"


def test_idor_evidence(cfg):
    s = scanner.scan(Client(BASE), "/graphql", cfg)
    idor = [r for r in s["results"] if r["id"] == "GQL05"][0]
    assert "000-00-0001" in idor["evidence"]


def test_cli_outputs(cfg, tmp_path):
    rc = cli.main(["-b", BASE, "-o", str(tmp_path)])
    assert rc == 1
    assert (tmp_path / "report.json").exists() and (tmp_path / "report.html").exists()
