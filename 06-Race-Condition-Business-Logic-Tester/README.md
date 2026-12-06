# 06 - Race Condition and Business Logic Tester

Scanners miss the bugs where every single request looks valid. The flaw is in the timing (check balance, wait, deduct) or in the rules (a negative quantity, a price sent by the browser, a step that can be skipped). This tool tests a local lab shop for six such flaws, proves each one with numbers the lab itself reports, and then runs the same tests on a fixed copy to show the difference.

## Lab use only

The target must be the bundled lab app on `127.0.0.1`. The client refuses any non-loopback address. Do not use these techniques on any system without written permission.

## What it tests

- Limit overrun: a one-time coupon redeemed by 12 parallel requests (CWE-362).
- Double spend: the whole balance transferred many times at once, TOCTOU (CWE-367).
- Negative transfer amount that pulls money from another user (CWE-20).
- Price tampering: the `price` field in the checkout body is trusted (CWE-472).
- Negative quantity that creates store credit (CWE-20).
- Workflow skip: ship an order that was never paid (CWE-841).
- Race requests are released together with a thread barrier, so they hit the server in the same moment.
- Score per target (critical 25, high 15, medium 8, low 3), grade A to F, OWASP A04:2021 (Insecure Design) and CWE for each finding, fix advice. HTML and JSON report. Exit code 1 when anything is found.

## Architecture

- `lab/app.py`: Flask shop with vulnerable routes and `/fixed` routes (lock around check and update, validation, server side prices, state check). Fake money, in memory.
- `racetest/client.py`: loopback-only HTTP client with `burst()` for parallel requests.
- `racetest/checks.py`: six checks. `scanner.py`: score and grade. `report.py`: JSON and HTML. `cli.py`: command line.
- `config.yaml`: endpoints, test users, burst size, severity weights, OWASP and CWE mapping.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/06-Race-Condition-Business-Logic-Tester
pip install -r requirements.txt
python -m lab.app 5006 &              # start the lab shop
python -m racetest http://127.0.0.1:5006 -o output
```

## Output on the lab

```
[vulnerable] grade F, risk 100/100, 6 findings (40 requests)
  CRITICAL Negative transfer amount pulls money from another user             A04:2021 CWE-20
  CRITICAL Client controls the price at checkout                              A04:2021 CWE-472
  CRITICAL Balance spent several times with parallel transfers (TOCTOU)       A04:2021 CWE-367
  HIGH     Negative quantity creates store credit                             A04:2021 CWE-20
  HIGH     Order ships without payment (step skipped)                         A04:2021 CWE-841
  HIGH     One-time coupon redeemed more than once (race condition)           A04:2021 CWE-362
[fixed] grade A, risk 0/100, 0 findings (40 requests)
```

Evidence from the report: `12 of 12 parallel requests accepted, balance +120 instead of +10`, and `balance 279, 12 parallel transfers of 279 all succeeded = 3348 moved`.

## What I learned

- A race needs a gap between check and update. Real apps have it in database round trips; the lab simulates it with a 50 ms sleep.
- The fix is atomicity (lock, row lock, unique constraint), not "check twice".
- Server must own prices, quantities and state transitions; the client only sends intent.

## Limitations

- Timing based tests are probabilistic on real servers; the lab gap makes them reliable. Real targets may need more requests or HTTP/2 single-packet techniques.
- Six fixed checks, no automatic discovery of endpoints.

## Next steps

- Add HTTP/2 single packet attack, multi-endpoint races (cart vs checkout), and a gift card / referral lab.

## Tests

```bash
python -m pytest -q
```
9 tests: all six findings on vulnerable routes, clean fixed routes, measured evidence, normal single coupon use, no money created on fixed transfers, burst helper, mapping and severity, CLI and reports, loopback refusal.

---
Satish R - https://www.linkedin.com/in/cybersatish
