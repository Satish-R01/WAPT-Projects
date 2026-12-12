# 12 - Password Reset Flow Tester

"Forgot password" is an account takeover feature if it is built badly. This tool drives the whole reset flow against a **local lab server** and proves each weakness from the real responses. The lab has a vulnerable `/v` and a fixed `/f` version to compare.

**Lab use only (permission ke bina use mat karo).** The client refuses any target that is not 127.0.0.1 / localhost, ignores system proxies, and the lab holds only fake users (alice@lab.test, bob@lab.test) with fake passwords. The "email" never leaves the machine: it lands in a local mail sink (`/lab/outbox`).

## What it does

| ID | Check | OWASP |
|---|---|---|
| RST01 | User enumeration via reset form | A07:2021 Identification and Authentication Failures (CWE-204) |
| RST02 | Reset token leaked in HTTP response | A04:2021 Insecure Design (CWE-640) |
| RST03 | Predictable / non-random reset token | A02:2021 Cryptographic Failures (CWE-330) |
| RST04 | Reset token never expires | A07:2021 Identification and Authentication Failures (CWE-613) |
| RST05 | Reset token can be reused | A07:2021 Identification and Authentication Failures (CWE-640) |
| RST06 | No rate limit on reset requests | A04:2021 Insecure Design (CWE-307) |
| RST07 | Weak password accepted on reset | A07:2021 Identification and Authentication Failures (CWE-521) |
| RST08 | Old sessions survive a password reset | A07:2021 Identification and Authentication Failures (CWE-613) |
| RST09 | Token not bound to the account (account takeover) | A01:2021 Broken Access Control (CWE-639) |

Each check starts from a clean lab state (`/lab/reset`), RST04 moves the lab clock 7 days forward instead of waiting, and the final score is a weighted risk (0-100) with a grade A-F.

## Architecture

```
lab/app.py         Flask lab: /v vulnerable, /f fixed, /lab/outbox mail sink, /lab/clock, /lab/reset
resettest/client   loopback-only HTTP client (no proxies)
resettest/checks   9 checks with evidence, OWASP mapping and fix text
resettest/scanner  weighted risk and grade per target
resettest/report   report.json + report.html
```

## How to run

```bash
pip install -r requirements.txt
python lab/app.py 5740 &          # start the lab
python -m resettest               # scan /v and /f, write output/
python -m pytest -q
```

Exit code: 1 = vulnerable lab found and fixed lab clean (expected), 2 = fixed lab still has a problem, 3 = refused (not loopback), 4 = lab not reachable.

## Output on the lab

```
vulnerable risk=100 grade=F
   RST01 VULN User enumeration via reset form - known=200 unknown=404 responses differ
   RST02 VULN Reset token leaked in HTTP response - token value found in the HTTP response
   RST03 VULN Predictable / non-random reset token - same token on every request; only 8 chars; equals sha1(email) prefix
   RST04 VULN Reset token never expires - token accepted after 7 days (HTTP 200)
   RST05 VULN Reset token can be reused - first=200 second=200
   RST06 VULN No rate limit on reset requests - 15 requests, throttled=False
   RST07 VULN Weak password accepted on reset - password '1' -> HTTP 200
   RST08 VULN Old sessions survive a password reset - old session still returns HTTP 200 after reset
   RST09 VULN Token not bound to the account (account takeover) - token of alice@lab.test reset password of bob@lab.test (login with new password: HTTP 200)
fixed      risk=  0 grade=A
   RST01 ok   User enumeration via reset form - known=200 unknown=200 identical responses
   RST02 ok   Reset token leaked in HTTP response - response carries no token
   RST03 ok   Predictable / non-random reset token - 3 different 43-char tokens
   RST04 ok   Reset token never expires - old token rejected (HTTP 400)
   RST05 ok   Reset token can be reused - first=200 second=400
   RST06 ok   No rate limit on reset requests - 15 requests, throttled=True
   RST07 ok   Weak password accepted on reset - password '1' -> HTTP 422
   RST08 ok   Old sessions survive a password reset - old session still returns HTTP 401 after reset
   RST09 ok   Token not bound to the account (account takeover) - other account unchanged (reset HTTP 200, login with new password HTTP 401)
```

## Fixes shown by `/f`

Same message and status for every email, token only in the email (CSPRNG, 15 minute life, single use), 5 requests per account then HTTP 429, password policy on reset, account taken from the token record only, all sessions revoked after reset.

## Limitations

- Tiny in-memory lab with a JSON API. Real apps may use CSRF tokens, captcha or signed JWT links.
- Timing based enumeration is not measured, only status and body differences.
- Host header poisoning of the reset link is covered in project 09.

## Tests

`python -m pytest -q` runs 22 tests: loopback refusal, each of the 9 checks vulnerable on `/v` and clean on `/f`, scan grades (F vs A), CLI exit codes and report files.

Satish R - https://www.linkedin.com/in/cybersatish
