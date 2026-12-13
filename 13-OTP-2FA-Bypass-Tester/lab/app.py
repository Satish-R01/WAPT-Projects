"""2FA lab (fake users only). /v/* is vulnerable, /f/* is fixed. Runs on loopback only.

Flow: POST login (user+password) -> pending token, OTP goes to a local mail sink -> POST verify (pending+otp) -> session.
/lab/outbox/<user> is the sink, /lab/clock moves lab time forward, /lab/reset restores fake data.
"""
import random
import secrets
import sys
import time
from flask import Flask, jsonify, request
from werkzeug.serving import make_server as _make

TTL = 300
MAX_TRIES = 5


def fresh():
    return {"users": {"alice": "Passw0rd!lab", "bob": "Bob#Secret2026"}, "pending": {}, "sessions": {},
            "outbox": {}, "offset": 0, "seq": 1000}


def make_app():
    app = Flask(__name__)
    S = {"s": fresh()}

    def now():
        return time.time() + S["s"]["offset"]

    def j(code, **kw):
        r = jsonify(kw)
        r.status_code = code
        return r

    @app.post("/lab/reset")
    def lab_reset():
        S["s"] = fresh()
        return j(200, ok=True)

    @app.post("/lab/clock")
    def lab_clock():
        S["s"]["offset"] += int((request.get_json(silent=True) or {}).get("advance", 0))
        return j(200, ok=True)

    @app.get("/lab/outbox/<user>")
    def outbox(user):
        return j(200, codes=S["s"]["outbox"].get(user, []))

    def start(user, otp, extra=None):
        pid = secrets.token_hex(8)
        S["s"]["pending"][pid] = {"user": user, "otp": otp, "ts": now(), "tries": 0, "used": False}
        S["s"]["outbox"].setdefault(user, []).append(otp)
        return pid

    def login(mode):
        d = request.get_json(silent=True) or {}
        u, p = d.get("user", ""), d.get("password", "")
        if S["s"]["users"].get(u) != p:
            return j(401, error="invalid credentials")
        if mode == "v":
            S["s"]["seq"] += 1
            otp = "%04d" % (S["s"]["seq"] % 10000)               # 4 digits, sequential
            pid = start(u, otp)
            # also hands out a session straight away (2FA is only a front-end step)
            sid = secrets.token_hex(8)
            S["s"]["sessions"][sid] = u
            return j(200, pending=pid, otp_hint=otp, early_session=sid)  # leaks OTP and session
        otp = "%06d" % secrets.randbelow(1000000)
        return j(200, pending=start(u, otp))

    def verify(mode):
        d = request.get_json(silent=True) or {}
        rec = S["s"]["pending"].get(d.get("pending", ""))
        otp = str(d.get("otp", ""))
        if not rec:
            return j(401, error="unknown pending token")
        age = now() - rec["ts"]
        if mode == "f":
            if rec["tries"] >= MAX_TRIES:
                return j(429, error="too many attempts, locked")
            rec["tries"] += 1
            if age > TTL or rec["used"] or otp != rec["otp"]:
                return j(401, success=False)
            rec["used"] = True
            sid = secrets.token_hex(16)
            S["s"]["sessions"][sid] = rec["user"]
            return j(200, success=True, session=sid)
        # vulnerable: no tries limit, no expiry, no single use, OTP of ANY pending record accepted
        ok = otp == rec["otp"] or any(otp == r["otp"] for r in S["s"]["pending"].values())
        sid = secrets.token_hex(8)
        S["s"]["sessions"][sid] = rec["user"]
        # session is issued even when the code is wrong; only the flag differs
        return j(200, success=bool(ok), session=sid)

    def me(mode):
        sid = request.headers.get("X-Session", "")
        u = S["s"]["sessions"].get(sid)
        if not u:
            return j(401, error="not logged in")
        return j(200, user=u)

    @app.post("/v/login")
    def v_login():
        return login("v")

    @app.post("/v/verify")
    def v_verify():
        return verify("v")

    @app.get("/v/me")
    def v_me():
        return me("v")

    @app.post("/f/login")
    def f_login():
        return login("f")

    @app.post("/f/verify")
    def f_verify():
        return verify("f")

    @app.get("/f/me")
    def f_me():
        return me("f")

    return app


def make_server(port=5750):
    return _make("127.0.0.1", port, make_app(), threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5750
    print(f"lab on http://127.0.0.1:{port}  (/v vulnerable, /f fixed)")
    make_server(port).serve_forever()
