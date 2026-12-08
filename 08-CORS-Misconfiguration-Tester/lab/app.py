"""Local lab app for CORS misconfiguration. 127.0.0.1 only, fake data only.

Routes without a prefix are VULNERABLE, routes under /fixed use an exact allowlist:
  /api/profile  reflects any Origin and allows credentials
  /api/account  accepts "Origin: null" with credentials (sandboxed iframe attack)
  /api/orders   origin.startswith("http://trusted.local")  -> http://trusted.local.evil.test passes
  /api/billing  origin.endswith("trusted.local")           -> http://eviltrusted.local passes
  /api/team     any subdomain of trusted.local, even over plain http, wildcard allowed
  /api/public   Access-Control-Allow-Origin: * (no private data)
  /api/safe     exact allowlist (already correct)
"""
import sys
from urllib.parse import urlparse

from flask import Flask, jsonify, request
from werkzeug.serving import make_server as _mk

app = Flask(__name__)
TRUSTED = "http://trusted.local"
ALLOW = {TRUSTED, "https://app.trusted.local"}
TOKEN = "session=lab-user-token"


def _authed():
    return TOKEN in request.headers.get("Cookie", "")


def _data(name):
    if not _authed():
        return jsonify(error="login required"), 401
    return jsonify(user="lab-user", item=name, secret="FAKE-SECRET-%s" % name)


def _cors(resp, origin, mode):
    if origin is None:
        return resp
    ok = False
    if mode == "reflect":
        ok = True
    elif mode == "null":
        ok = origin == "null" or origin in ALLOW
    elif mode == "prefix":
        ok = origin.startswith(TRUSTED)
    elif mode == "suffix":
        ok = origin.endswith("trusted.local")
    elif mode == "subdomain":
        host = urlparse(origin).hostname or ""
        ok = host == "trusted.local" or host.endswith(".trusted.local")
    elif mode == "exact":
        ok = origin in ALLOW
    if ok:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        if mode == "exact":
            resp.headers["Vary"] = "Origin"
    return resp


MODES = {"profile": "reflect", "account": "null", "orders": "prefix", "billing": "suffix", "team": "subdomain"}


def _make(name, mode, fixed):
    def view():
        origin = request.headers.get("Origin")
        m = "exact" if fixed else mode
        if request.method == "OPTIONS":
            from flask import make_response
            r = _cors(make_response("", 204), origin, m)
            if "Access-Control-Allow-Origin" in r.headers:
                r.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE" if not fixed else "GET"
            return r
        r = _data(name)
        resp = r if not isinstance(r, tuple) else app.make_response(r)
        return _cors(resp, origin, m)
    return view


for n, m in MODES.items():
    for fixed, pre in ((False, ""), (True, "/fixed")):
        app.add_url_rule("%s/api/%s" % (pre, n), "%s_%s" % (n, fixed), _make(n, m, fixed), methods=["GET", "OPTIONS"])


@app.route("/api/public")
@app.route("/fixed/api/public")
def public():
    r = jsonify(notice="public data")
    r.headers["Access-Control-Allow-Origin"] = "*"
    return r


@app.route("/api/safe")
@app.route("/fixed/api/safe")
def safe():
    return _cors(app.make_response(_data("safe")), request.headers.get("Origin"), "exact")


def reset_state():
    pass


def make_server(port=5008):
    return _mk("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5008, threaded=True)
