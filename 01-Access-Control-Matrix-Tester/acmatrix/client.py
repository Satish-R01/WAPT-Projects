"""Small HTTP layer. Stays inside the scope and keeps a rate limit."""
import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


# no proxy: the lab is on localhost
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class OutOfScope(Exception):
    pass


class Response:
    def __init__(self, status, body, headers):
        self.status = status
        self.body = body
        self.headers = headers

    @property
    def ok(self):
        return 200 <= self.status < 300


class Client:
    def __init__(self, base_url, scope=None, delay=0.0, timeout=5):
        self.base = base_url.rstrip("/")
        self.host = urlparse(self.base).netloc
        self.scope = scope or ["/"]  # allowed path prefixes
        self.delay = delay
        self.timeout = timeout
        self.requests_sent = 0
        self._last = 0.0

    def in_scope(self, path):
        return any(path.startswith(p) for p in self.scope)

    def request(self, method, path, token=None, data=None, headers=None):
        if not self.in_scope(path):
            raise OutOfScope(path)
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = "Bearer " + token
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs, method=method)
        self.requests_sent += 1
        try:
            with _OPENER.open(req, timeout=self.timeout) as r:
                return Response(r.status, r.read().decode(errors="replace"), dict(r.headers))
        except urllib.error.HTTPError as e:
            return Response(e.code, e.read().decode(errors="replace"), dict(e.headers))

    def login(self, username, password):
        r = self.request("POST", "/login", data={"username": username, "password": password})
        if not r.ok:
            return None
        return json.loads(r.body).get("token")
