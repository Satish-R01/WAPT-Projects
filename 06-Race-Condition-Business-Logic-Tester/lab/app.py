"""Local lab shop for race conditions and business logic flaws. In memory, fake money, 127.0.0.1 only.

Routes without a prefix are VULNERABLE, routes under /fixed are the fixed version (separate data):
  POST /api/login            {username, password} -> token   (alice / Alice#2026, bob / Bob#2026)
  GET  /api/me               balance and coupon use count
  POST /api/coupon/redeem    {code}  vulnerable: check then act with a gap, so parallel requests all pass (limit overrun)
  POST /api/transfer         {to, amount} vulnerable: check-then-deduct race, accepts negative amounts
  POST /api/checkout         {item, qty, price?} vulnerable: trusts client price and negative quantity
  POST /api/orders/<id>/ship vulnerable: ships without checking payment (workflow skip)
  /fixed/...                 lock around check+update, validation, server side prices, state machine
"""
import sys
import threading
import time

from flask import Flask, jsonify, request

app = Flask(__name__)
PRICES = {"usb-key": 25, "laptop": 900, "sticker": 2}
GAP = 0.05  # simulated database latency between check and update
STATE = {}
LOCK = threading.Lock()


def reset_state():
    with LOCK:
        STATE.clear()
        for v in ("v", "f"):
            STATE[v] = {"users": {"alice": {"pw": "Alice#2026", "balance": 100, "coupons": 0},
                                  "bob": {"pw": "Bob#2026", "balance": 100, "coupons": 0}},
                        "tokens": {}, "orders": {}, "next_order": 1, "lock": threading.Lock()}


reset_state()


def _ctx():
    v = "f" if request.path.startswith("/fixed") else "v"
    s = STATE[v]
    tok = request.headers.get("Authorization", "").replace("Bearer ", "")
    return v == "f", s, s["tokens"].get(tok)


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def register(prefix):
    def route(path, **kw):
        def deco(fn):
            app.add_url_rule(prefix + path, prefix + fn.__name__, fn, **kw)
            return fn
        return deco

    @route("/api/login", methods=["POST"])
    def login():
        fixed, s, _ = _ctx()
        d = request.get_json(silent=True) or {}
        u = s["users"].get(d.get("username"))
        if not u or u["pw"] != d.get("password"):
            return jsonify(error="bad credentials"), 401
        tok = "t-%s-%d" % (d["username"], len(s["tokens"]) + 1)
        s["tokens"][tok] = d["username"]
        return jsonify(token=tok)

    @route("/api/me")
    def me():
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        u = s["users"][user]
        return jsonify(user=user, balance=u["balance"], coupons=u["coupons"])

    @route("/api/coupon/redeem", methods=["POST"])
    def redeem():
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        if (request.get_json(silent=True) or {}).get("code") != "WELCOME10":
            return jsonify(error="invalid code"), 400
        u = s["users"][user]

        def do():
            if u["coupons"] >= 1:  # one use per user
                return jsonify(error="coupon already used"), 409
            time.sleep(GAP)
            u["coupons"] += 1
            u["balance"] += 10
            return jsonify(ok=True, balance=u["balance"])
        if fixed:
            with s["lock"]:
                return do()
        return do()

    @route("/api/transfer", methods=["POST"])
    def transfer():
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        d = request.get_json(silent=True) or {}
        to, amt = d.get("to"), d.get("amount")
        if to not in s["users"] or not _num(amt):
            return jsonify(error="bad request"), 400
        if fixed and (amt <= 0 or to == user):
            return jsonify(error="invalid amount"), 400
        src, dst = s["users"][user], s["users"][to]

        def do():
            if src["balance"] < amt and not (not fixed and amt < 0):
                return jsonify(error="insufficient funds"), 402
            time.sleep(GAP)
            src["balance"] -= amt
            dst["balance"] += amt
            return jsonify(ok=True, balance=src["balance"])
        if fixed:
            with s["lock"]:
                return do()
        return do()

    @route("/api/checkout", methods=["POST"])
    def checkout():
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        d = request.get_json(silent=True) or {}
        item, qty = d.get("item"), d.get("qty", 1)
        if item not in PRICES or not _num(qty):
            return jsonify(error="bad item"), 400
        if fixed and (not isinstance(qty, int) or qty < 1 or qty > 10):
            return jsonify(error="bad quantity"), 400
        price = PRICES[item] if fixed else d.get("price", PRICES[item])
        total = price * qty
        u = s["users"][user]
        if u["balance"] < total:
            return jsonify(error="insufficient funds"), 402
        u["balance"] -= total
        oid = s["next_order"]
        s["next_order"] += 1
        s["orders"][oid] = {"owner": user, "item": item, "paid": True, "state": "paid", "total": total}
        return jsonify(order_id=oid, total=total, balance=u["balance"])

    @route("/api/orders/<int:oid>/ship", methods=["POST"])
    def ship(oid):
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        o = s["orders"].get(oid)
        if not o or (fixed and o["owner"] != user):
            return jsonify(error="not found"), 404
        if fixed and o["state"] != "paid":
            return jsonify(error="order not paid"), 409
        o["state"] = "shipped"
        return jsonify(ok=True, state="shipped")

    @route("/api/orders/draft", methods=["POST"])
    def draft():
        fixed, s, user = _ctx()
        if not user:
            return jsonify(error="auth"), 401
        oid = s["next_order"]
        s["next_order"] += 1
        s["orders"][oid] = {"owner": user, "item": "usb-key", "paid": False, "state": "created", "total": 25}
        return jsonify(order_id=oid, state="created")


register("")
register("/fixed")


def make_server(port):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5006, threaded=True)
