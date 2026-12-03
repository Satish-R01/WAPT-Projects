"""Small vulnerable lab for command injection and SSTI. NOTHING is really executed:
the "shell" here is a fake one written in Python that only knows ping, nslookup, echo, sleep, id,
whoami and uname, and prints made up output. Templates run in Jinja2's SandboxedEnvironment.

/tools/ping       vulnerable: user input goes into a shell command, output is shown
/tools/dns        blind + weak filter: blocks ; | & but not $( ) or backticks, output is hidden
/tools/safe-ping  fixed: strict hostname check, no shell
/greet            SSTI: name is joined into the template text
/newsletter       SSTI in a POST form field
/greet-safe       fixed: name is passed as a variable
"""
import re
import shlex
import sys
import time

from flask import Flask, Response, request
from jinja2 import Environment, TemplateSyntaxError
from jinja2.sandbox import SandboxedEnvironment, SecurityError

app = Flask(__name__)
SANDBOX = SandboxedEnvironment()
SAFE_ENV = Environment(autoescape=True)
MAX_SLEEP = 3.0
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def fake_command(argv):
    if not argv:
        return ""
    cmd, args = argv[0], argv[1:]
    if cmd == "echo":
        return " ".join(args)
    if cmd == "sleep":
        try:
            time.sleep(max(0.0, min(float(args[0]), MAX_SLEEP)))
        except (IndexError, ValueError):
            return "sleep: invalid time interval"
        return ""
    if cmd == "id":
        return "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
    if cmd == "whoami":
        return "www-data"
    if cmd == "uname":
        return "Linux lab-web 6.1.0-lab #1 SMP x86_64 GNU/Linux"
    if cmd in ("ping", "nslookup"):
        host = args[-1] if args else ""
        if not HOST_RE.match(host):
            return "%s: unknown host %s" % (cmd, host)
        if cmd == "nslookup":
            return "Name: %s\nAddress: 127.0.0.1" % host
        return ("PING %s (127.0.0.1) 56(84) bytes of data.\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.04 ms\n"
                "1 packets transmitted, 1 received, 0%% packet loss" % host)
    return "sh: 1: %s: not found" % cmd


def fake_shell(line, depth=0):
    """Pretends to be /bin/sh -c. Handles $( ), backticks, ; && || | and new lines."""
    if depth > 3:
        return ""
    line = re.sub(r"\$\(([^()]*)\)", lambda m: fake_shell(m.group(1), depth + 1).strip(), line)
    line = re.sub(r"`([^`]*)`", lambda m: fake_shell(m.group(1), depth + 1).strip(), line)
    out = []
    for part in re.split(r"\|\||&&|;|\||\n", line):
        try:
            argv = shlex.split(part)
        except ValueError:
            out.append("sh: 1: Syntax error: Unterminated quoted string")
            continue
        res = fake_command(argv)
        if res:
            out.append(res)
    return "\n".join(out)


def page(title, body):
    return "<html><body><h1>%s</h1>%s<p><a href='/'>home</a></p></body></html>" % (title, body)


@app.route("/")
def index():
    return page("Network tools lab", """<ul>
<li><a href="/tools/ping?host=example.lab">Ping a host</a></li>
<li><a href="/tools/dns?domain=example.lab">DNS lookup</a></li>
<li><a href="/tools/safe-ping?host=example.lab">Safe ping</a></li>
<li><a href="/greet?name=guest">Greeting card</a></li>
<li><a href="/greet-safe?name=guest">Safe greeting</a></li>
<li><a href="/newsletter">Newsletter preview</a></li></ul>""")


@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "")
    out = fake_shell("ping -c 1 " + host)  # vulnerable: string joined into a shell command
    return page("Ping", "<pre>%s</pre>" % out)


@app.route("/tools/dns")
def dns():
    domain = request.args.get("domain", "")
    if any(c in domain for c in ";|&"):  # weak blocklist
        return page("DNS lookup", "<p>invalid characters</p>"), 400
    fake_shell("nslookup " + domain)  # output is not shown, so the bug is blind
    return page("DNS lookup", "<p>Lookup queued for %s</p>" % domain.replace("<", "&lt;"))


@app.route("/tools/safe-ping")
def safe_ping():
    host = request.args.get("host", "")
    if not HOST_RE.match(host):
        return page("Ping", "<p>bad host name</p>"), 400
    return page("Ping", "<pre>%s</pre>" % fake_command(["ping", "-c", "1", host]))


def render_unsafe(text):
    try:
        return SANDBOX.from_string(text).render(), 200
    except TemplateSyntaxError as ex:
        return "jinja2.exceptions.TemplateSyntaxError: %s" % ex, 500
    except (SecurityError, Exception) as ex:  # noqa: BLE001 - lab shows any template error
        return "template error: %s" % type(ex).__name__, 500


@app.route("/greet")
def greet():
    body, code = render_unsafe("<p>Hello " + request.args.get("name", "guest") + "!</p>")
    return page("Greeting", body), code


@app.route("/greet-safe")
def greet_safe():
    return page("Greeting", SAFE_ENV.from_string("<p>Hello {{ name }}!</p>").render(name=request.args.get("name", "guest")))


@app.route("/newsletter")
def newsletter():
    return page("Newsletter", """<form method="post" action="/newsletter/preview">
<input type="text" name="title" value="Monthly update"><input type="hidden" name="issue" value="12">
<input type="submit" value="Preview"></form>""")


@app.route("/newsletter/preview", methods=["POST"])
def newsletter_preview():
    body, code = render_unsafe("<h2>" + request.form.get("title", "") + "</h2>")  # vulnerable: title only
    issue = request.form.get("issue", "1").replace("<", "&lt;")  # issue is not part of the template
    return page("Preview", body + "<p>Issue %s</p>" % issue), code


def make_server(port):
    from werkzeug.serving import make_server as ms
    return ms("127.0.0.1", port, app, threaded=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5003
    app.run("127.0.0.1", port)
