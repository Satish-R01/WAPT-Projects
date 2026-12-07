# 07 - Path Traversal and LFI Tester

One `../` is easy to block, so developers add filters: strip `../`, block `..`, check the file extension. Each filter has a known bypass. This tool tests a local lab app with a payload ladder (plain, nested `....//`, URL-encoded, double-encoded, absolute path, NUL byte) on five file-reading endpoints plus a zip slip upload, shows which technique got through where, and then runs the same tests on a fixed copy.

## Lab use only

The target must be the bundled lab app on `127.0.0.1`. The client refuses any non-loopback address. The lab uses a fake in-memory file system, so the real disk is never read or written. Do not use these techniques on any system without written permission (permission ke bina use mat karo).

## What it tests

- `/download`: no check at all, plain `../../etc/passwd` works (CWE-22).
- `/docs`: removes `../` once, so `....//` turns back into `../` (filter bypass).
- `/img`: blocks `..` but decodes the value a second time, so `%252e%252e%252f` gets through (CWE-174).
- `/report`: blocks `..` but `os.path.join` lets an absolute path win (CWE-36).
- `/page`: must end in `.md`, but a NUL byte (`%00.md`) cuts the real file name (CWE-158).
- `/api/import`: archive entry name `../public/...` writes outside its folder, proven by reading the file back (zip slip, CWE-23).
- For each endpoint it climbs the ladder simplest first and stops at the first technique that returns a proof marker, for two targets: a fake `/etc/passwd` and a fake `.env` secret file.
- Score: critical 30, high 20 (capped at 100) and grade A to F. Every finding has OWASP Top 10 2021 (A01), CWE, evidence, payload and fix. Output: terminal, JSON, CSV and HTML. Exit code 1 when something is found.

## Architecture

- `lab/app.py`: Flask app with vulnerable routes and `/fixed` routes (resolve then compare with base folder, decode once, reject NUL and absolute paths).
- `pathtrav/payloads.py`: builds the payload ladder from config templates.
- `pathtrav/client.py`: loopback-only client that sends the query exactly as built.
- `pathtrav/checks.py`: traversal and zip slip checks. `scanner.py`: score and grade. `report.py`: JSON, CSV, HTML. `cli.py`: command line.
- `config.yaml`: endpoints, targets and markers, techniques, depth, OWASP and CWE mapping.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/07-Path-Traversal-LFI-Tester
pip install -r requirements.txt
python -m lab.app 5007 &              # start the lab app
python -m pathtrav http://127.0.0.1:5007 -o output
```

## Output on the lab

```
[vulnerable] grade F, risk 100/100, 11 findings (171 requests)
  CRITICAL Plain path traversal on /download                          CWE-22   etc/passwd
  CRITICAL Plain path traversal on /download                          CWE-22   app/secrets/.env
  CRITICAL Traversal filter bypass (nested ../) on /docs              CWE-22   etc/passwd
  CRITICAL Traversal filter bypass (nested ../) on /docs              CWE-22   app/secrets/.env
  CRITICAL Traversal via double URL encoding on /img                  CWE-174  etc/passwd
  CRITICAL Traversal via double URL encoding on /img                  CWE-174  app/secrets/.env
  CRITICAL Absolute path accepted on /report                          CWE-36   etc/passwd
  CRITICAL Absolute path accepted on /report                          CWE-36   app/secrets/.env
  CRITICAL Extension check bypass with NUL byte on /page              CWE-158  etc/passwd
  CRITICAL Extension check bypass with NUL byte on /page              CWE-158  app/secrets/.env
  CRITICAL Archive entry name writes outside its folder (zip slip)    CWE-23   zipslip-proof.txt
[fixed] grade A, risk 0/100, 0 findings (316 requests)
```

## What I learned

- A blacklist (`../`, `..`) is not a fix; each one was bypassed with a different trick.
- The right fix is the same everywhere: decode once, resolve the full path, and check it still starts with the allowed folder.
- Upload and archive extraction need the same check, otherwise it becomes arbitrary file write (zip slip).

## Limitations

- Linux style paths only, no Windows drive letters or UNC paths.
- Only query parameters and one JSON upload; headers, cookies and multipart names are not tested.
- The lab file system is fake, so real server behaviour (symlinks, permissions) is not covered.

## Next steps

- Add Windows path tricks (`..\\`, `C:\`), ZIP file building and a log poisoning check.

## Tests

```bash
python -m pytest -q
```
10 tests (the lab runs in a thread on port 5717): each technique on its endpoint, secret file read, fixed app clean, fixed app still serves legal files, zip slip write proof, payload builder, ladder order, non-loopback refusal, CLI and reports, mapping.

---
Satish R - https://www.linkedin.com/in/cybersatish
