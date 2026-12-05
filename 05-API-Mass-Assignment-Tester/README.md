# 05 - API Mass Assignment and Data Exposure Tester

Modern APIs often copy the whole JSON body into a database model. Then a normal user can send `"role": "admin"` or `"balance": 999999` and the server accepts it. Lists also return fields that were never meant for the client, like password hashes. This tool tests those problems against a small local lab API that has a vulnerable and a fixed version side by side.

**Please read:** lab use only. Do not use it on any system without written permission (permission ke bina use mat karo). The tool refuses any target that is not localhost.

OWASP: A01:2021 Broken Access Control, A04:2021 Insecure Design, A05:2021 Security Misconfiguration. OWASP API Security Top 10 2023: API1 (BOLA), API3 (Broken Object Property Level Authorization), API9. CWE-915, CWE-213, CWE-639, CWE-200.

## What it does

- Reads `/openapi.json` and notes internal fields documented in the public spec.
- Registration: sends privileged and business fields (`role`, `is_admin`, `balance`, `verified` ...) and reads the profile back to see which ones were really saved (proof, not just a 200).
- Profile update: tries to change its own `role` and `balance` after login.
- Data exposure: calls the user list as a normal user and checks every key for sensitive names (password hash, internal note, token).
- Order write: tries to change another user's order price and owner (BOLA combined with mass assignment).
- Every finding has severity, OWASP, API Top 10, CWE, evidence and a fix. Risk score 0 to 100 and a grade A to F.
- Output: terminal summary, JSON and HTML report. Exit code 1 if findings exist, 2 if the target is refused.

## Architecture

- `apiscan/client.py`: loopback-only JSON HTTP client.
- `apiscan/checks.py`: the five checks.
- `apiscan/scanner.py`: runs checks, scores, grades.
- `apiscan/report.py`: JSON and HTML.
- `apiscan/cli.py`: command line.
- `config.yaml`: fields to inject, sensitive name markers, weights and the OWASP/CWE mapping.
- `lab/app.py`: Flask lab with fake users in memory. `/api/...` is vulnerable, `/fixed/api/...` uses field allow-lists, response schemas and an ownership check, so the same tool proves both the bug and the fix.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/05-API-Mass-Assignment-Tester
pip install -r requirements.txt
python lab/app.py 5705 &
python -m apiscan http://127.0.0.1:5705 -o output
```

## Output on the lab

```
[vulnerable] grade F, risk 100/100, 6 findings (15 requests)
  CRITICAL Registration accepts privilege fields                          API3:2023 CWE-915
  CRITICAL Profile update lets a user change their own role/balance       API3:2023 CWE-915
  CRITICAL Any user can change another user's order (BOLA + mass assignment) API1:2023 CWE-639
  HIGH     Registration accepts business fields (balance, verified, account_type) API3:2023 CWE-915
  HIGH     User list returns sensitive fields: internal_note, password_hash API3:2023 CWE-213
  LOW      Public API spec documents internal fields                      API9:2023 CWE-200
[fixed] grade A, risk 0/100, 0 findings (15 requests)
```

## Limitations

- Field names to inject come from config, it does not learn them from real responses yet.
- Only JSON APIs with bearer tokens. No GraphQL.
- Lab values (balance 999999 etc.) are made up for the lab.

## Next steps

- Guess fields automatically from GET responses, add GraphQL and nested object tests.

## Tests

```bash
python -m pytest -q
```
9 tests: loopback refusal, all five findings on the vulnerable routes, clean fixed routes, proof that the lab really stores the role, no hash in the fixed list, severity and mapping, CLI and reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
