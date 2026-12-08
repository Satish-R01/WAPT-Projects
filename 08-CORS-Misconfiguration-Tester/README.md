# 08 - CORS Misconfiguration Tester

CORS tells the browser which other websites may read a response. If the server trusts the wrong origins and also allows cookies, an attacker's page can read a logged-in user's private data. This tool sends crafted `Origin` headers to a **local lab app**, checks what comes back, tests the preflight and scores the risk. The lab has 7 endpoints with typical mistakes and a `/fixed` version of each.

**Lab use only (permission ke bina use mat karo).** The client refuses any target that is not 127.0.0.1 or localhost. The lab holds only fake data.

## What it does

- Reflected origin: any attacker domain accepted with credentials.
- `null` origin accepted (sandboxed iframe or local file attack).
- Weak string checks: `startswith` (`trusted.local.evil.test`) and `endswith` (`eviltrusted.local`) bypasses.
- Any subdomain trusted, even over plain http (a hijacked subdomain becomes a way in).
- Wildcard `*`: low on public data, high if private data is in the body.
- Proof of impact: with a session cookie it checks that the private marker is readable (critical).
- Preflight: checks if `DELETE` is also allowed for the bad origin; flags missing `Vary: Origin`.
- Control check: after the fix the real front end must still be allowed.
- Mapping: OWASP A05:2021 Security Misconfiguration, CWE-942. Output: terminal, JSON, HTML. Exit code 1 when findings exist.

## Architecture

- `lab/app.py`: Flask lab, vulnerable routes and `/fixed` routes (`make_server(port)`).
- `cors/client.py` (loopback guard), `payloads.py`, `checks.py`, `scanner.py`, `report.py`, `cli.py`.
- `config.yaml`: base URL, trusted origin, endpoints, points.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/08-CORS-Misconfiguration-Tester
pip install -r requirements.txt
python lab/app.py 5008 &        # start the lab
python -m cors -o output        # test the vulnerable lab
python -m cors --fixed          # test the fixed lab
```

## Output on the lab

```
target http://127.0.0.1:5008: 48 requests, risk 100/100, 11 findings
  [critical] /api/account   null            Origin null accepted WITH credentials: sandboxed iframe or file:// page is trusted; private data readable
  [critical] /api/billing   suffix          Origin http://eviltrusted.local accepted WITH credentials: check only looks at the end of the string; private data readable
  [critical] /api/billing   subdomain-http  Origin http://x.trusted.local accepted WITH credentials: any subdomain, even over plain http, is trusted; private data readable
  [critical] /api/orders    prefix          Origin http://trusted.local.evil.test accepted WITH credentials: check only looks at the start of the string; private data readable
  [critical] /api/profile   arbitrary       Origin http://evil.test accepted WITH credentials: any attacker site is trusted (reflection); private data readable
  [critical] /api/profile   null            Origin null accepted WITH credentials: sandboxed iframe or file:// page is trusted; private data readable
  [critical] /api/profile   prefix          Origin http://trusted.local.evil.test accepted WITH credentials: check only looks at the start of the string; private data readable
  [critical] /api/profile   suffix          Origin http://eviltrusted.local accepted WITH credentials: check only looks at the end of the string; private data readable
  [critical] /api/profile   subdomain-http  Origin http://x.trusted.local accepted WITH credentials: any subdomain, even over plain http, is trusted; private data readable
  [critical] /api/team      subdomain-http  Origin http://x.trusted.local accepted WITH credentials: any subdomain, even over plain http, is trusted; private data readable
  [low     ] /api/public    wildcard        Wildcard Access-Control-Allow-Origin on public data
```

After the fix:

```
target http://127.0.0.1:5008/fixed: 38 requests, risk 5/100, 1 findings
  [low     ] /api/public    wildcard        Wildcard Access-Control-Allow-Origin on public data
```

## How to fix

Use an exact allowlist of full origins, never reflect the Origin header, never allow `null`, set `Vary: Origin`, and only send `Access-Control-Allow-Credentials` to origins you trust. Do not use string prefix/suffix checks.

## Limitations

Simple string-based probes only; no browser is used to confirm exploitation. Lab data is fake.

## Tests

8 tests: loopback guard, probe building, each vulnerable endpoint, bypass specificity, preflight note, fixed lab clean while the front end still works, risk score drop, CLI exit codes and reports.

---
Satish R - https://www.linkedin.com/in/cybersatish

Lab use only. Permission ke bina kisi real site par use mat karo.
