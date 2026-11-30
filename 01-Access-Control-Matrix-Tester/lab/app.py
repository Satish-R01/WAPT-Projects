"""Small vulnerable lab app. Some endpoints are broken on purpose, some are fixed.
Run only on localhost."""
import secrets
import sys

from flask import Flask, jsonify, request

USERS = {
    "alice": {"password": "alice123", "role": "user", "id": 1},
    "bob": {"password": "bob123", "role": "user", "id": 2},
    "carol": {"password": "carol123", "role": "manager", "id": 3},
    "admin": {"password": "admin123", "role": "admin", "id": 4},
}
ORDERS = {1: ("alice", "Laptop"), 2: ("alice", "Mouse"), 3: ("bob", "Phone")}


def create_app():
    app = Flask(__name__)
    sessions = {}

    def who():
        h = request.headers.get("Authorization", "")
        return sessions.get(h[7:]) if h.startswith("Bearer ") else None

    def deny(code=403):
        return jsonify(error="forbidden" if code == 403 else "login required"), code

    @app.post("/login")
    def login():
        d = request.get_json(silent=True) or {}
        u = USERS.get(d.get("username"))
        if not u or u["password"] != d.get("password"):
            return jsonify(error="bad login"), 401
        t = secrets.token_hex(8)
        sessions[t] = dict(u, name=d["username"])
        return jsonify(token=t)

    @app.get("/")
    def index():
        return ('<a href="/public/health">health</a> <a href="/admin/users">users</a> '
                '<a href="/admin/export">export</a> <a href="/admin/audit">audit</a>')

    @app.get("/public/health")
    def health():
        return jsonify(status="ok")

    # VULNERABLE: only checks that the user is logged in, not the role
    @app.get("/admin/users")
    def admin_users():
        if not who():
            return deny(401)
        return jsonify(users=[{"name": n, "role": u["role"]} for n, u in USERS.items()])

    # VULNERABLE: no check at all
    @app.get("/admin/export")
    def admin_export():
        return jsonify(export="all customer emails: alice@x.com, bob@x.com")

    # FIXED: admin only
    @app.get("/admin/audit")
    def admin_audit():
        u = who()
        if not u:
            return deny(401)
        if u["role"] != "admin":
            return deny()
        return jsonify(audit=["login admin", "login alice"])

    # VULNERABLE: no owner check (IDOR)
    @app.get("/api/orders/<int:oid>")
    def order(oid):
        if not who() or oid not in ORDERS:
            return deny(401) if not who() else (jsonify(error="not found"), 404)
        return jsonify(order=oid, owner=ORDERS[oid][0], item=ORDERS[oid][1])

    # FIXED: owner or admin
    @app.get("/api/profiles/<int:pid>")
    def profile(pid):
        u = who()
        if not u:
            return deny(401)
        if u["id"] != pid and u["role"] != "admin":
            return deny()
        return jsonify(profile=pid, secret_note="private data")

    # FIXED: manager or admin
    @app.get("/api/reports")
    def reports():
        u = who()
        if not u:
            return deny(401)
        if u["role"] not in ("manager", "admin"):
            return deny()
        return jsonify(reports=["Q3 sales"])

    # VULNERABLE: DELETE checks admin, POST was forgotten
    @app.route("/admin/cache", methods=["DELETE", "POST"])
    def cache():
        u = who()
        if not u:
            return deny(401)
        if request.method == "DELETE" and u["role"] != "admin":
            return deny()
        return jsonify(cache="cleared")

    return app


def make_server(port=0):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, create_app(), threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5001
    make_server(port).serve_forever()
