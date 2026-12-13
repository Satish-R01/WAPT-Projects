# 13 - OTP and 2FA Bypass Tester

## What it does

Tests the two-step login (password, then one-time code) of a **local lab app** and tries the classic 2FA bypasses: OTP leaked in the response, unlimited guessing, reuse, no expiry, skipping the second step, a session returned even for a wrong code, weak or sequential codes, and a code from another account. It runs every check against the vulnerable endpoints (`/v`) and the fixed ones (`/f`) and grades both, so you see the bug and the fix side by side.

**Lab use only.** The client refuses any host that is not loopback. The lab uses fake users and a local mail sink, nothing is sent anywhere. Never run these tests against a system you do not own or have written permission to test.

## Checks

| Rule | Finding | Reference |
|---|---|---|
| OTP01 | OTP leaked in the login response | A04 Insecure Design, A07 Identification and Authentication Failures |
| OTP02 | No limit on OTP guesses | A07 Identification and Authentication Failures |
| OTP03 | OTP can be used more than once | A07 Identification and Authentication Failures |
| OTP04 | OTP never expires | A07 Identification and Authentication Failures |
| OTP05 | 2FA step skipped: session issued after password only | A01 Broken Access Control, A07 |
| OTP06 | Response manipulation: session returned on a wrong OTP | A04 Insecure Design |
| OTP07 | Weak OTP: short or sequential | A02 Cryptographic Failures |
| OTP08 | OTP not bound to the user (cross-account OTP accepted) | A01 Broken Access Control |

## How to run

```bash
pip install -r requirements.txt
python -m otptest 
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
vulnerable risk=100 grade=F
   OTP01 VULN OTP leaked in the login response - login response field(s) ['otp_hint'] equal the mailed OTP
   OTP02 VULN No limit on OTP guesses - 12 wrong tries -> statuses [200]; correct OTP afterwards HTTP 200
   OTP03 VULN OTP can be used more than once - first use success=True, second use success=True (HTTP 200)
   OTP04 VULN OTP never expires - OTP 3600s old -> success=True (HTTP 200)
   OTP05 VULN 2FA step skipped: session issued after password only - /me returned HTTP 200 for user alice using a token from the password step only
   OTP06 VULN Response manipulation: session returned on a wrong OTP - wrong OTP -> HTTP 200 success=False but session works (/me HTTP 200)
   OTP07 VULN Weak OTP: short or sequential - OTPs ['1001', '1002', '1003', '1004']: length 4, sequential=True
   OTP08 VULN OTP not bound to the user (cross-account OTP accepted) - alice's pending token + bob's OTP -> success=True (HTTP 200)
fixed      risk=  0 grade=A
   OTP01 ok   OTP leaked in the login response - OTP only in the mail sink
   OTP02 ok   No limit on OTP guesses - 12 wrong tries -> statuses [401, 429]; correct OTP afterwards HTTP 429
   OTP03 ok   OTP can be used more than once - first use success=True, second use success=False (HTTP 401)
   OTP04 ok   OTP never expires - OTP 3600s old -> success=False (HTTP 401)
   OTP05 ok   2FA step skipped: session issued after password only - no usable session before OTP verification
   OTP06 ok   Response manipulation: session returned on a wrong OTP - wrong OTP -> HTTP 401 with no session
   OTP07 ok   Weak OTP: short or sequential - OTPs ['055579', '073188', '214854', '981380']: length 6, sequential=False
   OTP08 ok   OTP not bound to the user (cross-account OTP accepted) - alice's pending token + bob's OTP -> success=False (HTTP 401)
```

## Architecture

```
lab/app.py     Flask lab: /v/login /v/verify /v/me (bugs) and /f/* (fixed), /lab/outbox, /lab/clock, /lab/reset
otptest/client.py   loopback-only HTTP client (no proxies)
otptest/checks.py   8 checks (OTP01-OTP08) with evidence strings and fixes
otptest/scanner.py  runs the checks, risk score from config.yaml weights, grade A-F
otptest/report.py   report.json, report.html, findings.csv
```

Start the lab first: `python lab/app.py` (port 5750), then run the tester in another terminal.

## Fixes shown by `/f`

6-digit CSPRNG code, never returned to the client, 5 tries then HTTP 429, single use, 5 minute life, session only after success, code looked up only in the pending record of that login.

## Limitations

- Tiny in-memory lab with a JSON API. Real apps may use TOTP apps, push approval, SMS gateways or device cookies.
- Rate limiting by IP, race conditions on verify (see project 06) and SIM swap are out of scope.

## Next steps

Add TOTP window checks, "remember this device" cookie tests and backup code brute force.

## Tests

`python -m pytest -q` runs 22 tests: loopback refusal, each of the 8 checks vulnerable on `/v` and clean on `/f`, scan grades (F vs A), CLI exit codes, unreachable lab and report files.

Satish R - https://www.linkedin.com/in/cybersatish
