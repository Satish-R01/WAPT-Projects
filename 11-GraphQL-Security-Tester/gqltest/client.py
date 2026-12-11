import json
import urllib.request
import urllib.error

# never use system proxies: lab traffic stays on loopback
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
from urllib.parse import urlparse, quote


class OutOfScope(Exception):
    pass


def check_loopback(base):
    host = urlparse(base).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise OutOfScope(f"{host} is not loopback - lab use only")


class Client:
    def __init__(self, base):
        check_loopback(base)
        self.base = base.rstrip("/")

    def _do(self, req):
        try:
            with _OPENER.open(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode()

    def post(self, path, payload, token=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, json.dumps(payload).encode(), h, method="POST")
        st, hd, body = self._do(req)
        try:
            return st, hd, json.loads(body)
        except ValueError:
            return st, hd, None

    def get(self, path, query):
        st, hd, body = self._do(urllib.request.Request(self.base + path + "?query=" + quote(query)))
        try:
            return st, hd, json.loads(body)
        except ValueError:
            return st, hd, None
