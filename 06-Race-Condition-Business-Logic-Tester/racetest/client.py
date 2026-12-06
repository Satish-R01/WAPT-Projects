"""Tiny JSON HTTP client. Loopback only. Can fire N requests at the same moment (threads + barrier)."""
import http.client
import ipaddress
import json
import threading
import urllib.parse


class OutOfScope(Exception):
    pass


def _is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Response:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Client:
    def __init__(self, base, prefix=""):
        u = urllib.parse.urlparse(base)
        if u.scheme != "http" or not _is_loopback(u.hostname or ""):
            raise OutOfScope("refusing non-loopback target: %s" % base)
        self.host, self.port, self.prefix, self.requests = u.hostname, u.port or 80, prefix, 0
        self._lock = threading.Lock()

    def send(self, method, path, data=None, token=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        conn.request(method, self.prefix + path, json.dumps(data) if data is not None else None, h)
        r = conn.getresponse()
        body = r.read().decode("utf-8", "replace")
        conn.close()
        with self._lock:
            self.requests += 1
        return Response(r.status, body)

    def burst(self, method, path, data, token, n):
        """Send n identical requests released together. Returns the list of responses."""
        out, barrier = [None] * n, threading.Barrier(n)

        def work(i):
            barrier.wait()
            try:
                out[i] = self.send(method, path, data, token)
            except OSError:
                out[i] = Response(0, "")

        ts = [threading.Thread(target=work, args=(i,)) for i in range(n)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return out
