"""Local lab for broken authentication. In memory only, fake users, runs on 127.0.0.1.

Routes without a prefix are VULNERABLE, routes under /fixed are the fixed version:
  /login       vulnerable: tells apart unknown user / wrong password, sequential session ids,
               accepts a session id chosen by the client (fixation), no lockout, cookie without flags
  /logout      vulnerable: only deletes the cookie, the session stays valid on the server
  /reset       vulnerable: token = base64(user:counter), easy to guess
  /fixed/...   generic error, random ids, new id on login, flags, logout kills session,
               lockout after 5 wrong passwords, random reset token
"""
import base64
import secrets
import sys
import threading

from flask import Flask, jsonify, request

app = Flask(__name__)
USERS = {"alice": "Alice#2026", "bob": "Bob#2026"}
LOCK = threading.Lock()
STATE = {}


def reset_state():
    STATE.clear()
    STATE.update(counter=1000, sessions={}, fixed_sessions={}, fails={}, resets={"v": 100, "tokens": {}})


reset_state()


def _ok(u, p):
    return USERS.get(u) == p


@app.post("/login")
def login():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    if u not in USERS:
        return jsonify(error="Unknown user"), 401
    if not _ok(u, p):
        return jsonify(error="Wrong password"), 401
    with LOCK:
        sid = request.cookies.get("sid")           # fixation: reuses client supplied id
        if not sid:
            STATE["counter"] += 1
            sid = "sess-%d" % STATE["counter"]
        STATE["sessions"][sid] = u
    r = jsonify(ok=True)
    r.set_cookie("sid", sid)
    return r


@app.get("/profile")
def profile():
    u = STATE["sessions"].get(request.cookies.get("sid", ""))
    return (jsonify(user=u), 200) if u else (jsonify(error="login required"), 401)


@app.post("/logout")
def logout():
    r = jsonify(ok=True)
    r.delete_cookie("sid")                           # server side session is NOT removed
    return r


@app.post("/reset")
def reset():
    u = request.form.get("username", "")
    if u in USERS:
        with LOCK:
            STATE["resets"]["v"] += 1
            tok = base64.urlsafe_b64encode(("%s:%d" % (u, STATE["resets"]["v"])).encode()).decode()
        return jsonify(ok=True, token=tok)           # lab only: token returned instead of e-mailed
    return jsonify(ok=True)


@app.post("/fixed/login")
def f_login():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    with LOCK:
        if STATE["fails"].get(u, 0) >= 5:
            return jsonify(error="Account locked, try later"), 429
        if not _ok(u, p):
            STATE["fails"][u] = STATE["fails"].get(u, 0) + 1
            return jsonify(error="Invalid username or password"), 401
        STATE["fails"][u] = 0
        sid = secrets.token_urlsafe(32)              # always a new id, client value ignored
        STATE["fixed_sessions"][sid] = u
    r = jsonify(ok=True)
    r.set_cookie("sid", sid, httponly=True, samesite="Strict", secure=False)
    return r


@app.get("/fixed/profile")
def f_profile():
    u = STATE["fixed_sessions"].get(request.cookies.get("sid", ""))
    return (jsonify(user=u), 200) if u else (jsonify(error="login required"), 401)


@app.post("/fixed/logout")
def f_logout():
    STATE["fixed_sessions"].pop(request.cookies.get("sid", ""), None)
    r = jsonify(ok=True)
    r.delete_cookie("sid")
    return r


@app.post("/fixed/reset")
def f_reset():
    u = request.form.get("username", "")
    tok = secrets.token_urlsafe(32)
    if u in USERS:
        STATE["resets"]["tokens"][tok] = u
    return jsonify(ok=True, token=tok)               # lab only: shown instead of e-mailed


def make_server(port):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5004)
