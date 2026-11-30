# 01 - Access Control Matrix Tester

Broken access control is number one in the OWASP Top 10, so I wanted a tool that tests it properly. This one logs in as several roles, tries every endpoint as each role and compares the result with a policy file that says who should be allowed. It runs against a small lab app that is included.

**Please read:** use this only on targets you own or have permission to test. The tool refuses anything that is not localhost.

OWASP: A01:2021 Broken Access Control, A05:2021 Security Misconfiguration. WSTG: ATHZ-02, ATHZ-03, ATHZ-04, CONF-06, INFO-06.

## Screenshots

Terminal run against the lab:

![terminal](docs/images/terminal-scan.png)

Page 1 of the generated HTML report:

![report](docs/images/report-page.png)

## What it does

- Logs in as each role (user, bob, manager, admin) and also tests as anonymous.
- Crawls the app as admin and finds pages that are not in the policy file.
- Matrix check: every endpoint x every role. Finds missing auth and vertical escalation.
- Object check: alice asks for bob's order IDs and the other way round (horizontal access).
- Method check: tries POST, PUT, PATCH, DELETE where only one method was protected.
- Verify step: a finding only counts if the request works twice.
- Each finding has severity, OWASP and WSTG id, evidence, impact and fix.
- Output: terminal table, JSON and an HTML report.

## Architecture

- `acmatrix/client.py`: HTTP layer with scope prefixes and a delay between requests.
- `acmatrix/crawler.py`: follows links to find endpoints.
- `acmatrix/policy.py`: loads the policy JSON.
- `acmatrix/checks.py`: the checks and the OWASP mapping.
- `acmatrix/scanner.py`: the workflow (login, crawl, test, verify, sort).
- `acmatrix/report.py`: JSON and HTML output.
- `acmatrix/cli.py`: argparse command line.
- `lab/app.py`: Flask lab app with broken and fixed endpoints.

## How to run

```bash
pip install -r requirements.txt
python -m lab.app 5001 &
python -m acmatrix --target http://127.0.0.1:5001 --policy samples/policy.json \
  --cred user=alice:alice123 --cred bob=bob:bob123 \
  --cred manager=carol:carol123 --cred admin=admin:admin123 \
  --scope / --delay 0.05 --json report.json --html report.html
```

Options: `--target` base URL, `--scope` allowed path prefixes, `--delay` seconds between requests, `--json` and `--html` output files.

## Example

The lab has broken endpoints (`/admin/users`, `/admin/export`, `/api/orders/<id>`, POST on `/admin/cache`) and fixed ones (`/admin/audit`, `/api/profiles/<id>`, `/api/reports`). The run above gives 12 findings: 1 Critical, 9 High, 1 Medium, 1 Info. The fixed endpoints give no finding.

## What I'd check on a real test

- Does the UI hide a button but the API still works for that role?
- Do old API versions skip the check?
- Can I change my own role in a profile update?

## Limitations

- Needs a policy file, so it only finds what differs from the policy.
- Only token login with JSON. No cookies or CSRF handling.
- Only reads GET pages for the crawler.
- Methods like DELETE really run on the lab, so use a test copy.

## Next steps

- Read the policy from an OpenAPI file.
- Add a header bypass check (X-Original-URL).
- Add a CVSS score per finding.

## Tests

```bash
python -m pytest tests -q
```

18 tests: true positives, no false positives on the fixed endpoints, scope, delay, reports and CLI.

Satish R - https://www.linkedin.com/in/cybersatish
