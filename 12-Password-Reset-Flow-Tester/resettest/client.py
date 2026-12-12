import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

# never use system proxies: lab traffic stays on loopback
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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

    def call(self, method, path, payload=None, headers=None):
        h = {"Content-Type": "application/json", **(headers or {})}
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data, h, method=method)
        try:
            with _OPENER.open(req, timeout=10) as r:
                st, body = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            st, body = e.code, e.read().decode()
        try:
            return st, json.loads(body)
        except ValueError:
            return st, {}

    def post(self, path, payload=None, headers=None):
        return self.call("POST", path, payload or {}, headers)

    def get(self, path, headers=None):
        return self.call("GET", path, None, headers)
