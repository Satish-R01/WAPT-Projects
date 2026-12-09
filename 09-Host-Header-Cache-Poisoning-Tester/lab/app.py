"""Local lab app for Host header attacks. 127.0.0.1 only, fake data only.

Routes without a prefix are VULNERABLE, routes under /fixed are the repaired version:
  POST /reset-password   builds the reset link from the Host / X-Forwarded-Host header
  GET  /outbox           lab mail sink (shows the last reset mail, like a mail catcher)
  GET  /home             puts X-Forwarded-Host into a script URL and the page is cached by URL only
  GET  /old              redirects using the Host header (absolute Location)
  GET  /admin            "internal only" check based on the Host header
Fixed version uses a fixed canonical host, ignores forwarding headers, caches per Host and uses relative redirects.
"""
import sys

from flask import Flask, jsonify, make_response, redirect, request
from werkzeug.serving import make_server as _mk

app = Flask(__name__)
CANON = "app.lab.test"
OUTBOX, CACHE = [], {}


def _host(fixed):
    if fixed:
        return CANON
    return request.headers.get("X-Forwarded-Host") or request.headers.get("X-Host") or request.headers.get("X-Forwarded-Server") or request.host


def _make(fixed):
    sfx = "_f" if fixed else "_v"

    def reset():
        email = (request.get_json(silent=True) or {}).get("email", "")
        link = "http://%s/reset?token=FAKE-TOKEN-1234" % _host(fixed)
        OUTBOX.append({"to": email, "link": link})
        return jsonify(status="mail sent")

    def outbox():
        return jsonify(OUTBOX[-1] if OUTBOX else {})

    def home():
        key = request.full_path + (request.host if fixed else "")
        if key in CACHE:
            r = make_response(CACHE[key])
            r.headers["X-Cache"] = "HIT"
            return r
        html = "<html><script src='http://%s/static/app.js'></script><h1>Lab home</h1></html>" % _host(fixed)
        CACHE[key] = html
        r = make_response(html)
        r.headers["X-Cache"] = "MISS"
        r.headers["Cache-Control"] = "public, max-age=300"
        return r

    def old():
        if fixed:
            r = make_response("", 302)
            r.headers["Location"] = "/new"
            return r
        r = make_response("", 302)
        r.headers["Location"] = "http://%s/new" % request.host
        return r

    def admin():
        if not fixed and request.host.split(":")[0] == "admin.internal":
            return jsonify(panel="internal admin", secret="FAKE-INTERNAL-KEY")
        return jsonify(error="forbidden"), 403

    return {"reset": reset, "outbox": outbox, "home": home, "old": old, "admin": admin}, sfx


for fixed, prefix in ((False, ""), (True, "/fixed")):
    views, sfx = _make(fixed)
    app.add_url_rule(prefix + "/reset-password", "reset" + sfx, views["reset"], methods=["POST"])
    app.add_url_rule(prefix + "/outbox", "outbox" + sfx, views["outbox"])
    app.add_url_rule(prefix + "/home", "home" + sfx, views["home"])
    app.add_url_rule(prefix + "/old", "old" + sfx, views["old"])
    app.add_url_rule(prefix + "/admin", "admin" + sfx, views["admin"])


def make_server(port=5009):
    OUTBOX.clear()
    CACHE.clear()
    return _mk("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5009
    print("lab on http://127.0.0.1:%d (fake data, lab use only)" % port)
    make_server(port).serve_forever()
