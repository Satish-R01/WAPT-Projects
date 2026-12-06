import argparse
import sys

from . import config, report, scanner
from .client import Client, OutOfScope


def main(argv=None):
    p = argparse.ArgumentParser(prog="racetest", description="Test a LOCAL lab shop for race conditions and business logic flaws. "
                                "Lab use only - never use without written permission.")
    p.add_argument("target", help="base URL, loopback only, e.g. http://127.0.0.1:5006")
    p.add_argument("-c", "--config")
    p.add_argument("-p", "--profile", action="append")
    p.add_argument("-o", "--output", default="output")
    a = p.parse_args(argv)
    cfg = config.load(a.config)
    results = []
    try:
        for name in a.profile or list(cfg["target_profiles"]):
            results.append(scanner.run(Client(a.target, cfg["target_profiles"][name]), cfg, name))
    except OutOfScope as e:
        print("refused:", e)
        return 2
    report.write_all(results, a.output)
    for r in results:
        print("[%s] grade %s, risk %d/100, %d findings (%d requests)" % (r["target"], r["grade"], r["risk_score"], len(r["findings"]), r["requests"]))
        for f in r["findings"]:
            print("  %-8s %-66s %s %s" % (f["severity"].upper(), f["title"], f["owasp"], f["cwe"]))
    return 1 if any(r["findings"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
