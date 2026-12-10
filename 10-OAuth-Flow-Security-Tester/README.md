# 10 - OAuth 2.0 Flow Security Tester

OAuth and "Login with ..." flows break in the same few places: loose `redirect_uri` matching, no `state`, no PKCE, reusable codes, scopes that grow. This tool walks the authorization code flow against a **local lab OAuth server** and proves each weakness with the real response (Location header, token body). The lab has a vulnerable version and a `/fixed` version.

**Lab use only (permission ke bina use mat karo).** The client refuses any target that is not 127.0.0.1 or localhost, never follows redirects, and the canary domain `evil.test` is never contacted. The lab holds only fake data (user alice, fake tokens).

## What it does

- redirect_uri bypass: prefix match, other path on the same host, `registered@evil` userinfo trick, path traversal - checks whether the server redirects the code to the attacker URL (critical).
- Missing `state` (login CSRF), implicit flow still enabled (`response_type=token`).
- Scope escalation: asks for `read admin` as a client registered only for `read`, then exchanges the code and reads the token scope.
- Token endpoint: code exchange without PKCE verifier, redirect_uri not bound to the code, code replay, missing `Cache-Control: no-store`.
- Each finding has OWASP/CWE mapping, evidence and a fix, and the run gets a 0-100 risk score. Output: terminal, JSON, HTML. Exit code 1 when findings exist.

## Architecture

- `lab/app.py`: Flask lab with `/authorize`, `/token`, `/userinfo`, vulnerable and `/fixed` (`make_server(port)`).
- `oauthtest/client.py` (loopback guard, no redirect following), `scanner.py` (probes, PKCE S256 helper, scoring), `report.py`, `cli.py`.
- `config.yaml`: base URL, client id, registered redirect, canary domain, scopes, points.

## How to run

```bash
cd WAPT-Projects/10-OAuth-Flow-Security-Tester
pip install -r requirements.txt
python lab/app.py 5010          # terminal 1
python -m oauthtest             # terminal 2: vulnerable lab
python -m oauthtest --fixed     # repaired lab
python -m pytest -q
```

## Output on the lab

```
target http://127.0.0.1:5010: 17 requests, risk 100/100, 11 findings
  [critical] /authorize           prefix match (registered host + .evil)       CWE-601
  [critical] /authorize           different path on same host                  CWE-601
  [critical] /authorize           subdomain of evil with registered userinfo   CWE-601
  [critical] /authorize           path traversal                               CWE-601
  [high    ] /authorize           request without state                        CWE-352
  [medium  ] /authorize           response_type=token                          CWE-598
  [high    ] /authorize           scope=read admin                             CWE-269
  [high    ] /token               exchange without code_verifier               CWE-345
  [high    ] /token               different redirect_uri at /token             CWE-345
  [low     ] /token               token response headers                       CWE-525
  [high    ] /token               replay same code                             CWE-294
target http://127.0.0.1:5010/fixed: 15 requests, risk 0/100, 0 findings
```

## What I learned / how to fix

- Compare `redirect_uri` exactly against the registered full URL. Prefix and wildcard matching leaks codes.
- Require `state` and PKCE (S256), bind the code to client and redirect_uri, make it single use.
- Drop the implicit flow, limit scopes per client, send `Cache-Control: no-store` on token responses.

## Limitations

Simulated single-user lab (no real login page, no refresh tokens, no OIDC id_token checks, no client authentication). Only the authorization code flow and implicit flow are probed. No scan of real providers.

## Tests

`python -m pytest -q` starts the lab in a thread on port 5720 and runs 9 tests: loopback guard, all 8 weakness kinds found on the vulnerable lab, zero findings on `/fixed`, evidence, mapping, PKCE helper and CLI exit codes.

Satish R - https://www.linkedin.com/in/cybersatish
