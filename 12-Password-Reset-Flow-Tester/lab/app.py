"""Password reset lab (fake users only). /v/* is vulnerable, /f/* is fixed.

/lab/outbox/<email> is a local mail sink: the reset "email" lands there instead of being sent.
/lab/clock moves the lab clock forward so token expiry can be tested without waiting.
"""
import hashlib
import secrets
import sys
import time
from flask import Flask, jsonify, request
from werkzeug.serving import make_server as _make

TTL = 900


def fresh_state():
    return {"users": {"alice@lab.test": "Passw0rd!lab", "bob@lab.test": "Bob#Secret2026"},
            "tokens": {}, "sessions": {}, "outbox": {}, "offset": 0, "hits": {}}


def make_app():
    app = Flask(__name__)
    S = {"s": fresh_state()}

    def now():
        return time.time() + S["s"]["offset"]

    def j(code, **kw):
        r = jsonify(kw)
        r.status_code = code
        return r

    @app.post("/lab/reset")
    def lab_reset():
        S["s"] = fresh_state()
        return j(200, ok=True)

    @app.post("/lab/clock")
    def lab_clock():
        S["s"]["offset"] += int((request.get_json(silent=True) or {}).get("advance", 0))
        return j(200, ok=True)

    @app.get("/lab/outbox/<email>")
    def outbox(email):
        return j(200, mails=S["s"]["outbox"].get(email, []))

    # ---- vulnerable ----
    @app.post("/v/forgot")
    def v_forgot():
        email = (request.get_json(silent=True) or {}).get("email", "")
        if email not in S["s"]["users"]:
            return j(404, error="no account with that email")
        token = hashlib.sha1(email.encode()).hexdigest()[:8]          # derived from email only
        S["s"]["tokens"][token] = {"email": email, "ts": now(), "used": False}
        S["s"]["outbox"].setdefault(email, []).append(token)
        return j(200, message="reset link sent", debug_token=token)   # leaked in response

    @app.post("/v/reset")
    def v_reset():
        b = request.get_json(silent=True) or {}
        t = S["s"]["tokens"].get(b.get("token"))
        if not t:
            return j(400, error="bad token")
        target = b.get("email", t["email"])                           # trusts body email, not token owner
        S["s"]["users"][target] = b.get("new_password", "")           # no password policy, no expiry, no single use
        return j(200, message="password changed")

    @app.post("/v/login")
    def v_login():
        b = request.get_json(silent=True) or {}
        if S["s"]["users"].get(b.get("email")) == b.get("password"):
            sid = secrets.token_hex(8)
            S["s"]["sessions"][sid] = b["email"]
            return j(200, session=sid)
        return j(401, error="bad credentials")

    @app.get("/v/me")
    def v_me():
        e = S["s"]["sessions"].get(request.headers.get("X-Session"))
        return j(200, email=e) if e else j(401, error="no session")

    # ---- fixed ----
    @app.post("/f/forgot")
    def f_forgot():
        email = (request.get_json(silent=True) or {}).get("email", "")
        h = S["s"]["hits"]
        h[email] = h.get(email, 0) + 1
        if h[email] > 5:
            return j(429, error="too many requests")
        if email in S["s"]["users"]:
            token = secrets.token_urlsafe(32)
            S["s"]["tokens"][token] = {"email": email, "ts": now(), "used": False}
            S["s"]["outbox"].setdefault(email, []).append(token)
        return j(200, message="if the account exists, a reset link was sent")

    @app.post("/f/reset")
    def f_reset():
        b = request.get_json(silent=True) or {}
        t = S["s"]["tokens"].get(b.get("token"))
        if not t or t["used"] or now() - t["ts"] > TTL:
            return j(400, error="invalid or expired token")
        pw = b.get("new_password", "")
        if len(pw) < 10 or pw.lower() == pw or pw.isalpha():
            return j(422, error="password too weak")
        t["used"] = True
        S["s"]["users"][t["email"]] = pw
        for sid in [k for k, v in S["s"]["sessions"].items() if v == t["email"]]:
            del S["s"]["sessions"][sid]
        return j(200, message="password changed")

    @app.post("/f/login")
    def f_login():
        return v_login()

    @app.get("/f/me")
    def f_me():
        return v_me()

    return app


def make_server(port=5740):
    return _make("127.0.0.1", port, make_app(), threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5740
    print(f"lab on http://127.0.0.1:{port}  (/v vulnerable, /f fixed)")
    make_server(port).serve_forever()
