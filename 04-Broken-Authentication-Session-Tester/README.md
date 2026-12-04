# 04 - Broken Authentication and Session Tester

Login pages break in quiet ways: the error message tells you which usernames exist, session ids can be guessed, logout does not really log out, there is no lockout, and reset tokens are predictable. This tool tests all of that against a small local lab app that has a vulnerable and a fixed version side by side.

**Please read:** lab use only. Do not use it on any system without written permission. The tool refuses any target that is not localhost.

OWASP: A07:2021 Identification and Authentication Failures. CWE-204, CWE-1004, CWE-330, CWE-384, CWE-613, CWE-307, CWE-640. WSTG: IDNT-04, SESS-01/02/03/06, ATHN-03, ATHN-09.

## What it does

- User enumeration: compares status and message for an unknown user and a known user with a wrong password.
- Cookie flags: reads the raw `Set-Cookie` and checks HttpOnly and SameSite.
- Session id strength: logs in 12 times, detects sequential ids and estimates entropy in bits from the samples.
- Session fixation: plants its own session id before login and checks if the server keeps it.
- Logout: reuses the old session id after logout.
- Lockout: sends 10 wrong passwords and checks for a 423 or 429, then checks the right password still works.
- Reset token: requests several reset tokens, decodes them, and flags tokens made of username plus counter or with low entropy.
- Every finding has severity, OWASP, CWE, WSTG, evidence and a fix. Risk score 0 to 100 and a grade A to F.
- Output: terminal summary, JSON and HTML report. Exit code 1 if findings exist, 2 if the target is refused.

## Architecture

- `authscan/client.py`: loopback-only HTTP client that keeps raw cookie headers.
- `authscan/checks.py`: the seven checks.
- `authscan/scanner.py`: runs the checks, scores, grades.
- `authscan/report.py`: JSON and HTML.
- `authscan/cli.py`: command line.
- `config.yaml`: lab user, sample counts, thresholds and the OWASP/CWE/WSTG mapping.
- `lab/app.py`: Flask lab with fake users in memory. `/login` is vulnerable, `/fixed/login` is the fixed version, so the same tool proves both the bug and the fix.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/04-Broken-Authentication-Session-Tester
pip install -r requirements.txt
python lab/app.py 5704 &
python -m authscan http://127.0.0.1:5704 -o output
```

## Example

```
[vulnerable] grade F, risk 100/100, 7 findings (36 requests)
  CRITICAL Session ids are sequential numbers                 A07:2021 CWE-330
  CRITICAL Reset token is just the username and a counter     A07:2021 CWE-640
  HIGH     Server accepts a session id chosen before login    A07:2021 CWE-384
  HIGH     Session still works after logout                   A07:2021 CWE-613
  HIGH     No lockout or rate limit after 10 wrong passwords  A07:2021 CWE-307
  MEDIUM   Login tells valid and invalid usernames apart      A07:2021 CWE-204
  MEDIUM   Session cookie missing HttpOnly, SameSite          A07:2021 CWE-1004
[fixed] grade A, risk 0/100, 0 findings (36 requests)
```

## What I'd check on a real test

- Timing differences between unknown and known usernames (needs many samples).
- Cookie `Secure` flag and session expiry on an HTTPS target.
- MFA bypass, password policy and "remember me" tokens.

## Limitations

- Entropy is an estimate from a few samples, not a proof of randomness.
- Needs a known test account in `config.yaml`.
- Form login only, no JSON or OAuth flows yet.

## Next steps

- Add JWT session checks, MFA tests and a timing analysis.

## Tests

```bash
python -m pytest -q
```
8 tests: loopback refusal, all 7 findings on the vulnerable side, zero findings on the fixed side, entropy ordering, lockout, CLI exit codes and reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
