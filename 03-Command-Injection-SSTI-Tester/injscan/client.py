"""HTTP layer. Only talks to loopback, keeps a delay between requests and measures time."""
import ipaddress
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlparse

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # no proxy: lab is local


class OutOfScope(Exception):
    pass


def check_loopback(base_url):
    host = urlparse(base_url).hostname or ""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        raise OutOfScope("cannot resolve %r" % host)
    if not ip.is_loopback:
        raise OutOfScope("%s is not localhost. This tool is lab only, it will not test it." % host)
    return str(ip)


class Response:
    def __init__(self, status, body, headers, elapsed):
        self.status = status
        self.body = body
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.elapsed = elapsed


class Client:
    def __init__(self, base_url, delay=0.0, timeout=15, scope=None):
        check_loopback(base_url)
        self.base = base_url.rstrip("/")
        self.delay = delay
        self.timeout = timeout
        self.scope = scope or ["/"]
        self.requests_sent = 0
        self._last = 0.0

    def request(self, method, path, params=None):
        if not any(path.startswith(p) for p in self.scope):
            raise OutOfScope(path)
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        data = None
        url = self.base + path
        if params:
            if method == "GET":
                url += "?" + urlencode(params)
            else:
                data = urlencode(params).encode()
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        self.requests_sent += 1
        start = time.monotonic()
        try:
            with _OPENER.open(req, timeout=self.timeout) as r:
                body, status, hdrs = r.read().decode(errors="replace"), r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            body, status, hdrs = e.read().decode(errors="replace"), e.code, dict(e.headers)
        self._last = time.time()
        return Response(status, body, hdrs, time.monotonic() - start)
