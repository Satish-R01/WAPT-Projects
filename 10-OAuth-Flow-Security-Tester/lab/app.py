"""Local OAuth 2.0 / OIDC-style lab. 127.0.0.1 only, fake data only.

Routes without a prefix are VULNERABLE, routes under /fixed are the repaired version:
  GET  /authorize   authorization endpoint (user alice is auto signed in)
  POST /token       code exchange
  GET  /userinfo    needs Bearer token
Vulnerable: redirect_uri only checked by prefix, state optional, PKCE ignored, code reusable and not bound
to redirect_uri, implicit flow on, scope not limited, token response cacheable.
Fixed: exact redirect_uri, state required, PKCE S256 required, single-use bound codes, no implicit, scope limited, no-store.
"""
import base64
import hashlib
import secrets
import sys
from urllib.parse import urlencode

from flask import Flask, jsonify, redirect, request
from werkzeug.serving import make_server as _mk

app = Flask(__name__)
CLIENT = {"id": "lab-spa", "redirect": "https://app.lab.test/callback", "scope": "read"}
CODES, TOKENS = {}, {}


def _s256(v):
    return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def _make(fixed):
    sfx = "_f" if fixed else "_v"

    def authorize():
        a = request.args
        if a.get("client_id") != CLIENT["id"]:
            return jsonify(error="unauthorized_client"), 400
        ru = a.get("redirect_uri", "")
        ok = ru == CLIENT["redirect"] if fixed else ru.startswith(CLIENT["redirect"].rsplit("/", 1)[0])
        if not ok:
            return jsonify(error="invalid_redirect_uri"), 400
        rt = a.get("response_type")
        if rt == "token":
            if fixed:
                return jsonify(error="unsupported_response_type"), 400
            tok = secrets.token_hex(8)
            TOKENS[tok] = {"user": "alice", "scope": CLIENT["scope"]}
            return redirect(ru + "#" + urlencode({"access_token": tok, "token_type": "bearer"}), 302)
        if rt != "code":
            return jsonify(error="unsupported_response_type"), 400
        if fixed and not a.get("state"):
            return jsonify(error="invalid_request", error_description="state required"), 400
        if fixed and (a.get("code_challenge_method") != "S256" or not a.get("code_challenge")):
            return jsonify(error="invalid_request", error_description="PKCE S256 required"), 400
        scope = a.get("scope", CLIENT["scope"])
        if fixed and scope != CLIENT["scope"]:
            return jsonify(error="invalid_scope"), 400
        code = secrets.token_hex(8)
        CODES[(fixed, code)] = {"ru": ru, "chal": a.get("code_challenge"), "scope": scope, "used": False}
        q = {"code": code}
        if a.get("state"):
            q["state"] = a["state"]
        return redirect(ru + "?" + urlencode(q), 302)

    def token():
        f = request.form
        c = CODES.get((fixed, f.get("code", "")))
        if not c:
            return jsonify(error="invalid_grant"), 400
        if fixed:
            if c["used"]:
                return jsonify(error="invalid_grant", error_description="code already used"), 400
            if f.get("redirect_uri") != c["ru"]:
                return jsonify(error="invalid_grant", error_description="redirect_uri mismatch"), 400
            if not f.get("code_verifier") or _s256(f["code_verifier"]) != c["chal"]:
                return jsonify(error="invalid_grant", error_description="PKCE failed"), 400
        c["used"] = True
        tok = secrets.token_hex(8)
        TOKENS[tok] = {"user": "alice", "scope": c["scope"]}
        r = jsonify(access_token=tok, token_type="bearer", scope=c["scope"])
        if fixed:
            r.headers["Cache-Control"] = "no-store"
            r.headers["Pragma"] = "no-cache"
        return r

    def userinfo():
        t = TOKENS.get(request.headers.get("Authorization", "").replace("Bearer ", ""))
        if not t:
            return jsonify(error="invalid_token"), 401
        return jsonify(user=t["user"], scope=t["scope"], email="alice@lab.test")

    return {"authorize": authorize, "token": token, "userinfo": userinfo}, sfx


for fixed, prefix in ((False, ""), (True, "/fixed")):
    views, sfx = _make(fixed)
    app.add_url_rule(prefix + "/authorize", "authorize" + sfx, views["authorize"])
    app.add_url_rule(prefix + "/token", "token" + sfx, views["token"], methods=["POST"])
    app.add_url_rule(prefix + "/userinfo", "userinfo" + sfx, views["userinfo"])


def make_server(port=5010):
    CODES.clear()
    TOKENS.clear()
    return _mk("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5010
    print("lab on http://127.0.0.1:%d (fake data, lab use only)" % port)
    make_server(port).serve_forever()
