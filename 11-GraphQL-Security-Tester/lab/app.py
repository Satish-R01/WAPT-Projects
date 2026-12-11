"""Tiny GraphQL-style lab server (fake data only). /graphql is vulnerable, /fixed/graphql is hardened.

It implements just enough GraphQL (fields, args, aliases, nested selections, __schema, batching)
to practise the common GraphQL weaknesses on localhost.
"""
import re
import sys
from flask import Flask, jsonify, request
from werkzeug.serving import make_server as _make

USERS = {
    1: {"id": 1, "name": "alice", "email": "alice@lab.test", "role": "admin", "ssn": "000-00-0001", "friends": [2, 3]},
    2: {"id": 2, "name": "bob", "email": "bob@lab.test", "role": "user", "ssn": "000-00-0002", "friends": [1, 3]},
    3: {"id": 3, "name": "carol", "email": "carol@lab.test", "role": "user", "ssn": "000-00-0003", "friends": [1, 2]},
}
TOKENS = {"tok-bob": 2}           # fake token -> user id
PASSWORDS = {"alice": "Lab-Only-Pass-1"}
SCHEMA = {"types": ["Query", "User", "Mutation"], "fields": ["user", "users", "me", "login", "ssn", "email", "friends"]}
TOKEN_RE = re.compile(r'\s*([A-Za-z_][A-Za-z0-9_]*|"[^"]*"|-?\d+|[{}():,])')


class GqlError(Exception):
    pass


def tokenize(q):
    pos, out = 0, []
    q = re.sub(r"#.*", "", q)
    while pos < len(q):
        if q[pos:].strip() == "":
            break
        m = TOKEN_RE.match(q, pos)
        if not m:
            raise GqlError("Syntax Error")
        out.append(m.group(1))
        pos = m.end()
    return out


def parse_selection(t, i):
    """t[i] == '{' -> returns (fields, next index). field = dict(alias,name,args,sel)"""
    if t[i] != "{":
        raise GqlError("Syntax Error: expected {")
    i += 1
    fields = []
    while t[i] != "}":
        name = t[i]
        alias = name
        i += 1
        if t[i] == ":":
            alias = name
            name = t[i + 1]
            i += 2
        args = {}
        if t[i] == "(":
            i += 1
            while t[i] != ")":
                k = t[i]
                v = t[i + 2]
                args[k] = v.strip('"') if v.startswith('"') else int(v)
                i += 3
                if t[i] == ",":
                    i += 1
            i += 1
        sel = None
        if t[i] == "{":
            sel, i = parse_selection(t, i)
        fields.append({"alias": alias, "name": name, "args": args, "sel": sel})
        if t[i] == ",":
            i += 1
    return fields, i + 1


def parse(q):
    t = tokenize(q)
    if t and t[0] in ("query", "mutation"):
        t = t[1:]
        if t[0] != "{":
            t = t[1:]
    try:
        return parse_selection(t, 0)[0]
    except IndexError:
        raise GqlError("Syntax Error: unexpected end")


def depth(fields):
    return 1 + max((depth(f["sel"]) for f in fields if f["sel"]), default=0)


def count_aliases(fields):
    return len(fields) + sum(count_aliases(f["sel"]) for f in fields if f["sel"])


def resolve_user(uid, sel, ctx, secure):
    u = USERS.get(uid)
    if not u:
        return None
    out = {}
    for f in sel:
        n = f["name"]
        if n in ("ssn", "email") and secure and ctx["uid"] != uid and ctx["role"] != "admin":
            out[f["alias"]] = None
        elif n == "friends":
            out[f["alias"]] = [resolve_user(x, f["sel"] or [], ctx, secure) for x in u["friends"]]
        elif n in u:
            out[f["alias"]] = u[n]
        else:
            hint = ' Did you mean "email"?' if (n.startswith("em") and not secure) else ""
            raise GqlError(f'Cannot query field "{n}" on type "User".{hint}')
    return out


def execute(q, ctx, secure):
    fields = parse(q)
    if secure and (depth(fields) > 4 or count_aliases(fields) > 12):
        raise GqlError("Query too complex")
    data = {}
    for f in fields:
        n = f["name"]
        if n == "__schema":
            if secure:
                raise GqlError("Introspection is disabled")
            data[f["alias"]] = SCHEMA
        elif n == "user":
            if secure and ctx["uid"] is None:
                raise GqlError("Authentication required")
            data[f["alias"]] = resolve_user(f["args"].get("id"), f["sel"] or [], ctx, secure)
        elif n == "users":
            if secure and ctx["role"] != "admin":
                raise GqlError("Not authorized")
            data[f["alias"]] = [resolve_user(i, f["sel"] or [], ctx, secure) for i in USERS]
        elif n == "login":
            if secure and ctx.setdefault("_logins", 0) >= 3:
                raise GqlError("Too many login attempts")
            ctx["_logins"] = ctx.get("_logins", 0) + 1
            a = f["args"]
            ok = PASSWORDS.get(a.get("user")) == a.get("password")
            data[f["alias"]] = "tok-fake-admin" if ok else None
        else:
            raise GqlError(f'Cannot query field "{n}" on type "Query".')
    return data


def make_app():
    app = Flask(__name__)

    def handle(secure):
        tok = request.headers.get("Authorization", "").replace("Bearer ", "")
        uid = TOKENS.get(tok)
        base = {"uid": uid, "role": USERS[uid]["role"] if uid else None}
        body = request.get_json(silent=True)
        if body is None:
            return jsonify({"errors": [{"message": "Bad JSON"}]}), 400
        batch = isinstance(body, list)
        items = body if batch else [body]
        if secure and len(items) > 5:
            return jsonify({"errors": [{"message": "Batch too large"}]}), 400
        res = []
        for it in items:
            ctx = dict(base)
            try:
                res.append({"data": execute(it.get("query", ""), ctx, secure)})
            except GqlError as e:
                res.append({"errors": [{"message": str(e)}]})
        r = jsonify(res if batch else res[0])
        if request.method == "POST":
            r.headers["Cache-Control"] = "no-store"
        return r

    app.add_url_rule("/graphql", "vuln", lambda: handle(False), methods=["POST"])
    app.add_url_rule("/fixed/graphql", "fixed", lambda: handle(True), methods=["POST"])
    # GET on the vulnerable endpoint also executes queries (CSRF risk)
    @app.get("/graphql")
    def vget():
        q = request.args.get("query", "")
        try:
            return jsonify({"data": execute(q, {"uid": None, "role": None}, False)})
        except GqlError as e:
            return jsonify({"errors": [{"message": str(e)}]})
    return app


def make_server(port=5730):
    return _make("127.0.0.1", port, make_app(), threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5730
    print(f"lab on http://127.0.0.1:{port}  (/graphql vulnerable, /fixed/graphql hardened)")
    make_server(port).serve_forever()
