import argparse

from . import config, report, scanner
from .client import OutOfScope


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hhi", description="Host header injection and cache poisoning tester (loopback lab only)")
    ap.add_argument("--base", help="lab base URL (loopback only)")
    ap.add_argument("--fixed", action="store_true", help="test the /fixed version of the lab")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    if a.base:
        cfg["base"] = a.base
    try:
        res = scanner.scan(cfg, cfg["fixed_prefix"] if a.fixed else "")
    except OutOfScope as e:
        print("ERROR:", e)
        return 2
    report.write(res, a.out)
    print("target %s: %d requests, risk %d/100, %d findings" % (res["target"], res["requests"], res["risk_score"], len(res["findings"])))
    for f in res["findings"]:
        print("  [%-8s] %-20s %-32s %s" % (f["severity"], f["endpoint"], f["probe"], f["cwe"]))
    return 1 if res["findings"] else 0
