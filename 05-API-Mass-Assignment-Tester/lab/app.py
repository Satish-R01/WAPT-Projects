"""Local lab API for mass assignment and data exposure. In memory, fake data, 127.0.0.1 only.

Routes without a prefix are VULNERABLE, routes under /fixed are the fixed version:
  POST /api/register   vulnerable: copies every JSON key into the user (role, is_admin, balance ...)
  PUT  /api/me         vulnerable: same, so a normal user can promote themselves
  GET  /api/users      vulnerable: returns password hashes and internal notes of all users
  PUT  /api/orders/<id> vulnerable: any logged in user can change any order and its price/owner
  GET  /openapi.json   lists the hidden fields, which helps an attacker guess them
  /fixed/...           allow-list of fields, response schema, ownership check
"""
import hashlib
import sys
import threading

from flask import Flask, jsonify, request

app = Flask(__name__)
LOCK = threading.Lock()
STATE = {}
SAFE_WRITE = {"username", "password", "email", "display_name"}
PUBLIC = ("id", "username", "display_name")


def reset_state():
    with LOCK:
        STATE.clear()
        STATE.update(
            users={1: {"id": 1, "username": "admin", "password_hash": "h1", "email": "admin@lab.local", "role": "admin",
                       "is_admin": True, "balance": 0, "verified": True, "internal_note": "lab seed account"},
                   2: {"id": 2, "username": "alice", "password_hash": "h2", "email": "alice@lab.local", "role": "user",
                       "is_admin": False, "balance": 50, "verified": True, "internal_note": "likes discounts"}},
            tokens={}, next_id=3,
            orders={10: {"id": 10, "owner_id": 2, "item": "usb-key", "price": 25},
                    11: {"id": 11, "owner_id": 1, "item": "server", "price": 900}})


reset_state()


def _hash(p):
    return hashlib.sha256(("lab" + p).encode()).hexdigest()[:16]


def _new_user(data, fixed):
    uid = STATE["next_id"]
    STATE["next_id"] += 1
    u = {"id": uid, "username": "", "password_hash": "", "email": "", "role": "user", "is_admin": False,
         "balance": 0, "verified": False, "internal_note": ""}
    for k, v in data.items():
        if fixed and k not in SAFE_WRITE:
            continue
        if k == "password":
            u["password_hash"] = _hash(str(v))
        else:
            u[k] = v
    u["id"] = uid if fixed else u.get("id", uid)
    STATE["users"][u["id"]] = u
    return u


def _auth():
    tok = request.headers.get("Authorization", "").replace("Bearer ", "")
    return STATE["users"].get(STATE["tokens"].get(tok))


def _view(u, fixed, own=False):
    if not fixed:
        return dict(u)
    if own:
        return {k: u[k] for k in ("id", "username", "email", "role", "balance", "verified")}
    return {k: u.get(k) for k in PUBLIC}


def _register(fixed):
    data = request.get_json(silent=True) or {}
    with LOCK:
        u = _new_user(data, fixed)
    return jsonify(_view(u, fixed, True)), 201


def _login(fixed):
    data = request.get_json(silent=True) or {}
    with LOCK:
        for u in STATE["users"].values():
            if u["username"] == data.get("username") and u["password_hash"] == _hash(str(data.get("password", ""))):
                tok = "tok-%d-%d" % (u["id"], len(STATE["tokens"]))
                STATE["tokens"][tok] = u["id"]
                return jsonify(token=tok)
    return jsonify(error="bad credentials"), 401


def _me_get(fixed):
    u = _auth()
    return (jsonify(_view(u, fixed, True)), 200) if u else (jsonify(error="login"), 401)


def _me_put(fixed):
    u = _auth()
    if not u:
        return jsonify(error="login"), 401
    data = request.get_json(silent=True) or {}
    with LOCK:
        for k, v in data.items():
            if fixed and k not in SAFE_WRITE - {"password"}:
                continue
            u[k] = v
    return jsonify(_view(u, fixed, True))


def _users(fixed):
    if not _auth():
        return jsonify(error="login"), 401
    return jsonify([_view(u, fixed) for u in STATE["users"].values()])


def _order_put(oid, fixed):
    u = _auth()
    o = STATE["orders"].get(oid)
    if not u:
        return jsonify(error="login"), 401
    if not o:
        return jsonify(error="not found"), 404
    if fixed and o["owner_id"] != u["id"]:
        return jsonify(error="not found"), 404
    data = request.get_json(silent=True) or {}
    with LOCK:
        for k, v in data.items():
            if fixed and k != "item":
                continue
            o[k] = v
    return jsonify(o)


def _spec(fixed):
    props = ["username", "password", "email", "display_name"]
    if not fixed:
        props += ["role", "is_admin", "balance", "verified", "internal_note", "password_hash"]
    return jsonify(openapi="3.0.0", paths={"/api/register": {"post": {"requestBody": {"properties": props}}}})


for pre, fx in (("", False), ("/fixed", True)):
    app.add_url_rule(pre + "/api/register", "reg" + pre, lambda fx=fx: _register(fx), methods=["POST"])
    app.add_url_rule(pre + "/api/login", "login" + pre, lambda fx=fx: _login(fx), methods=["POST"])
    app.add_url_rule(pre + "/api/me", "meg" + pre, lambda fx=fx: _me_get(fx), methods=["GET"])
    app.add_url_rule(pre + "/api/me", "mep" + pre, lambda fx=fx: _me_put(fx), methods=["PUT"])
    app.add_url_rule(pre + "/api/users", "us" + pre, lambda fx=fx: _users(fx), methods=["GET"])
    app.add_url_rule(pre + "/api/orders/<int:oid>", "op" + pre, lambda oid, fx=fx: _order_put(oid, fx), methods=["PUT"])
    app.add_url_rule(pre + "/openapi.json", "spec" + pre, lambda fx=fx: _spec(fx), methods=["GET"])


def make_server(port):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5005)
