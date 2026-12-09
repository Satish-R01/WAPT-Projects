# 09 - Host Header and Cache Poisoning Tester

Many apps trust the `Host` header or `X-Forwarded-Host` to build links, redirects and script URLs. An attacker who controls that header can poison password reset mails, get a bad page stored in a cache, or reach "internal" pages. This tool sends crafted host headers to a **local lab app** and proves each issue with a unique canary domain. The lab has a vulnerable version and a `/fixed` version of each endpoint.

**Lab use only (permission ke bina use mat karo).** The client refuses any target that is not 127.0.0.1 or localhost. The canary domain `evil.test` is never contacted. The lab holds only fake data.

## What it does

- Password reset poisoning: sends the reset request with a canary in `Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, then reads the lab mail sink to see if the link uses the canary (critical).
- Web cache poisoning: poisons a cache-busted URL with `X-Forwarded-Host`, then asks again without the header. If the clean request returns the canary with `X-Cache: HIT`, the cache is poisoned (critical).
- Header reflection: finds other override headers reflected into the page (high).
- Redirect built from `Host` (medium, CWE-601).
- Virtual host access control bypass: `/admin` is 403, but `Host: admin.internal` returns 200 (high).
- Each finding has OWASP/CWE mapping and a fix. Output: terminal, JSON, HTML. Exit code 1 when findings exist.

## Architecture

- `lab/app.py`: Flask lab, vulnerable routes and `/fixed` routes (`make_server(port)`), with a small in-lab cache and mail sink.
- `hhi/client.py` (loopback guard, custom Host allowed), `scanner.py` (probes and scoring), `report.py`, `cli.py`.
- `config.yaml`: base URL, canary domain, override headers, points.

## How to run

```bash
cd WAPT-Projects/09-Host-Header-Cache-Poisoning-Tester
pip install -r requirements.txt
python lab/app.py 5009          # terminal 1
python -m hhi                   # terminal 2: vulnerable lab
python -m hhi --fixed           # repaired lab
python -m pytest -q
```

## Output on the lab

```
target http://127.0.0.1:5009: 18 requests, risk 100/100, 9 findings
  [critical] /reset-password      Host header                      CWE-640
  [critical] /reset-password      X-Forwarded-Host header          CWE-640
  [critical] /reset-password      X-Host header                    CWE-640
  [critical] /reset-password      X-Forwarded-Server header        CWE-640
  [critical] /home                X-Forwarded-Host + cache buster  CWE-444
  [high    ] /home                X-Host                           CWE-644
  [high    ] /home                X-Forwarded-Server               CWE-644
  [medium  ] /old                 Host header                      CWE-601
  [high    ] /admin               Host: admin.internal             CWE-284
target http://127.0.0.1:5009/fixed: 18 requests, risk 0/100, 0 findings
```

## What I learned / how to fix

- Never build absolute URLs from `Host`. Use a configured canonical host.
- Trust `X-Forwarded-*` only from your own proxy, and include any header that changes the page in the cache key (or strip it at the edge).
- Host-based "internal only" checks are not access control.

## Limitations

The cache and mail sink are simulated inside the lab, a real CDN has more behaviour (cache key rules, TTL). Only GET/POST on a few fixed endpoints. No scan of real hosts.

## Tests

7 tests with the lab started in a thread on port 5719: loopback guard, all five finding kinds, canary proof, cache HIT proof, clean fixed lab, vhost bypass, CLI exit codes and reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
