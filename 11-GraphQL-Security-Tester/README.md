# 11 - GraphQL Security Tester

GraphQL APIs have their own set of problems: introspection left on, unlimited depth, alias and batch abuse, missing object level authorization, helpful error messages. This tool sends crafted queries to a **local lab GraphQL-style server** and proves each weakness from the real response. The lab has a vulnerable `/graphql` and a hardened `/fixed/graphql` to compare.

**Lab use only (permission ke bina use mat karo).** The client refuses any target that is not 127.0.0.1 / localhost, ignores system proxies, and the lab holds only fake data (users alice, bob, carol, fake SSNs, fake tokens).

## What it does

| ID | Check | OWASP API Top 10 (2023) |
|---|---|---|
| GQL01 | Introspection enabled | API8 Security Misconfiguration |
| GQL02 | No query depth limit (8 nested levels) | API4 Unrestricted Resource Consumption |
| GQL03 | Alias overloading (60 aliases in one request) | API4 |
| GQL04 | Batching: 30 operations in one HTTP request, including login guesses | API2 Broken Authentication |
| GQL05 | Object level authorization missing: low privilege token reads the admin's `ssn` | API1 BOLA (CWE-639) |
| GQL06 | Field suggestions ("Did you mean ...") leak schema | API8 |
| GQL07 | Queries accepted over GET | API8 / CSRF |

Each scan gets a risk score (severity weights) and a grade A-F. The JSON and HTML reports list evidence per check.

## Architecture

```
lab/app.py   mini GraphQL engine (parser, aliases, nesting, __schema, batching) - vulnerable and fixed endpoints
gqltest/     client (loopback only) -> checks.py (7 checks) -> scanner (score, grade) -> report (JSON, HTML)
config.yaml  base URL, fake token, alias/depth/batch sizes
```

## How to run

```
pip install -r requirements.txt
python lab/app.py &                 # starts the lab on 127.0.0.1:5730
python -m gqltest -o output
python -m pytest -q
```

## Output on the lab

```
vulnerable risk=100 grade=F
   GQL01 VULN Introspection enabled - __schema returned type list
   GQL02 VULN No query depth limit - 8 nested levels executed
   GQL03 VULN Alias overloading - 60 aliases in one request all executed
   GQL04 VULN Batching allows brute force - 30 operations in one HTTP request, one password guess worked (fake lab account)
   GQL05 VULN Object level authorization missing (IDOR) - low privilege token read admin ssn field (000-00-0001)
   GQL06 VULN Field suggestions leak schema - error message suggests real field names
   GQL07 VULN Queries accepted over GET - GET query executed
fixed      risk=  0 grade=A
   (all 7 checks ok)
```

## Fixes shown by `/fixed/graphql`

Introspection off, depth limit 4, alias limit 12, batch limit 5, login attempt limit, authentication plus field level authorization for `ssn` / `email`, no suggestions, POST only.

## Limitations

- The lab implements a small subset of GraphQL (no variables, fragments or directives).
- Real servers need their own endpoint path and auth, set in `config.yaml`; only use them with written permission.

## Tests

`python -m pytest -q` runs 8 tests: parser, depth and alias counting, loopback refusal, all 7 findings on the vulnerable lab, a clean fixed lab, IDOR evidence and the CLI exit code.

Satish R - https://www.linkedin.com/in/cybersatish
