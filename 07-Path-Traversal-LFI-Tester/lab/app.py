"""Local lab app for path traversal / LFI / zip-slip. 127.0.0.1 only. The file system is a FAKE in-memory dict,
the real disk is never read or written.

Routes without a prefix are VULNERABLE, routes under /fixed are the fixed version:
  GET  /download?name=   plain traversal (no check)
  GET  /docs?file=       removes "../" once, so "....//" survives
  GET  /img?path=        blocks ".." but decodes the value a second time
  GET  /report?file=     blocks ".." but os.path.join lets an absolute path win
  GET  /page?name=       must end in .md, but a NUL byte truncates the real file name
  POST /api/import       {entries:[{name, content}]} writes names unchecked (zip slip)
  GET  /public/<name>    serves /app/public (used to prove the write)
"""
import posixpath
import sys
import urllib.parse

from flask import Flask, jsonify, request

app = Flask(__name__)

FS0 = {
    "/app/files/readme.txt": "Public readme for the lab app.\n",
    "/app/docs/guide.txt": "User guide v1.\n",
    "/app/images/logo.txt": "LOGO-BYTES\n",
    "/app/reports/q1.txt": "Q1 report (fake numbers).\n",
    "/app/pages/home.md": "# Home\nWelcome to the lab.\n",
    "/app/public/index.txt": "public index\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nlabuser:x:1000:1000::/home/labuser:/bin/bash\n",
    "/app/secrets/.env": "LAB_FAKE_SECRET_KEY=not-a-real-secret-0000\nDB_PASSWORD=lab-only\n",
}
FS = dict(FS0)


def reset_state():
    FS.clear()
    FS.update(FS0)


def norm(p):
    return posixpath.normpath(p)


def read(path):
    if path in FS:
        return jsonify({"path": path, "content": FS[path]})
    return jsonify({"error": "not found"}), 404


def safe(base, name):
    """Fixed version: no NUL, no absolute path, result must stay inside base."""
    if "\x00" in name or name.startswith("/"):
        return None
    p = norm(posixpath.join(base, name))
    return p if p.startswith(base + "/") else None


def register(prefix):
    fixed = prefix == "/fixed"

    def route(path, **kw):
        def deco(fn):
            app.add_url_rule(prefix + path, prefix + fn.__name__, fn, **kw)
            return fn
        return deco

    @route("/download")
    def download():
        name = request.args.get("name", "")
        if fixed:
            p = safe("/app/files", name)
            return read(p) if p else (jsonify({"error": "bad path"}), 400)
        return read(norm("/app/files/" + name))

    @route("/docs")
    def docs():
        name = request.args.get("file", "")
        if fixed:
            p = safe("/app/docs", name)
            return read(p) if p else (jsonify({"error": "bad path"}), 400)
        name = name.replace("../", "")
        return read(norm("/app/docs/" + name))

    @route("/img")
    def img():
        v = request.args.get("path", "")
        if ".." in v:
            return jsonify({"error": "blocked"}), 400
        if fixed:
            p = safe("/app/images", v)
            return read(p) if p else (jsonify({"error": "bad path"}), 400)
        return read(norm("/app/images/" + urllib.parse.unquote(v)))

    @route("/report")
    def report():
        v = request.args.get("file", "")
        if ".." in v:
            return jsonify({"error": "blocked"}), 400
        if fixed:
            p = safe("/app/reports", v)
            return read(p) if p else (jsonify({"error": "bad path"}), 400)
        return read(norm(posixpath.join("/app/reports", v)))

    @route("/page")
    def page():
        v = request.args.get("name", "")
        if not v.endswith(".md"):
            return jsonify({"error": "only .md pages"}), 400
        if fixed:
            p = safe("/app/pages", v)
            return read(p) if p else (jsonify({"error": "bad path"}), 400)
        return read(norm("/app/pages/" + v.split("\x00")[0]))

    @route("/api/import", methods=["POST"])
    def import_():
        data = request.get_json(silent=True) or {}
        done = []
        for e in data.get("entries", []):
            name = str(e.get("name", ""))
            if fixed:
                p = safe("/app/uploads", name)
                if not p:
                    return jsonify({"error": "bad entry name %r" % name}), 400
            else:
                p = norm("/app/uploads/" + name)
            FS[p] = str(e.get("content", ""))
            done.append(p)
        return jsonify({"written": done})

    @route("/public/<path:name>")
    def public(name):
        return read(norm("/app/public/" + name))


register("")
register("/fixed")


def make_server(port):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5007, threaded=True)
