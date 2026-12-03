"""Command line."""
import argparse
import os
import sys

from . import config, report, scanner
from .client import Client, OutOfScope


def build_parser():
    p = argparse.ArgumentParser(prog="injscan", description="Command injection and SSTI tester (localhost lab only)")
    p.add_argument("url", help="base URL of the lab, e.g. http://127.0.0.1:5003")
    p.add_argument("-c", "--config", help="settings file (default config.yaml)")
    p.add_argument("--only", choices=["cmdi", "ssti"], action="append", help="run only these checks")
    p.add_argument("--no-time", action="store_true", help="skip the slow time based tests")
    p.add_argument("--delay", type=float, help="seconds between requests")
    p.add_argument("-o", "--out", help="folder for report.json and report.html")
    p.add_argument("--json", action="store_true", help="print JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cfg = config.load(args.config)
    except OSError as ex:
        print("cannot read config: %s" % ex, file=sys.stderr)
        return 2
    try:
        client = Client(args.url, delay=args.delay if args.delay is not None else cfg.get("delay", 0))
        result = scanner.run(client, cfg, only=args.only, time_based=False if args.no_time else None)
    except OutOfScope as ex:
        print("refused: %s" % ex, file=sys.stderr)
        return 2
    except OSError as ex:
        print("cannot reach %s: %s" % (args.url, ex), file=sys.stderr)
        return 2
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
            f.write(report.to_json(result))
        with open(os.path.join(args.out, "report.html"), "w", encoding="utf-8") as f:
            f.write(report.to_html(result))
        print("reports written to %s" % args.out, file=sys.stderr)
    print(report.to_json(result) if args.json else report.text(result))
    vulns = [f for f in result["findings"] if f["severity"] in ("Critical", "High", "Medium")]
    return 1 if vulns else 0
