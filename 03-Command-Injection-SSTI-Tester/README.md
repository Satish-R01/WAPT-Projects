# 03 - Command Injection and SSTI Tester

Command injection and server-side template injection both turn one input field into code running on the server. I wanted a tool that finds every input in an app, tests it with harmless payloads and proves the bug in a safe way: echo output for command injection, a time delay when the output is hidden, and a maths result for template injection. It runs against a small lab app that is included.

**Please read:** lab use only. Do not use it on any system without written permission. The tool refuses any target that is not localhost.

OWASP: A03:2021 Injection, A05:2021 Security Misconfiguration. CWE-78, CWE-1336, CWE-209. WSTG: INPV-12, INPV-18, ERRH-01.

## What it does

- Crawls the app and collects injection points: URL parameters and GET/POST form fields (hidden fields too).
- Command injection with output: sends `echo A''B` after 7 separators (`;`, `&&`, `|`, `||`, new line, `$( )`, backticks). A shell removes the quotes, so if the page shows `AB` but not `A''B`, the command really ran. Plain reflection can't fool it.
- Blind command injection: sends `sleep 2` with the same separators and compares with a baseline. Before reporting it sends `sleep 0` and `sleep 2` again, so a slow server is not a false positive.
- Filter check: notes which separators the server blocks, and marks the filter as bypassed when another separator still works.
- SSTI: sends `{{a*b}}`, `${a*b}`, `<%= a*b %>` and `#{a*b}` with random numbers and looks for the product. After a hit it sends `{{7*'7'}}` to tell Jinja2 (7777777) from Twig (49).
- Template error leak: sends a polyglot `${{<%[%'"}}%\.` and checks if the error page names the template engine.
- Every finding has severity, confidence, OWASP, CWE and WSTG ids, payload, evidence and fix.
- Risk score 0 to 100 from severity and confidence (weights in `config.yaml`).
- Output: terminal table, JSON and HTML report. Exit code 1 when real findings exist, 2 when the target is refused.

Payloads only use `echo` and `sleep` for commands and maths for templates. Nothing reads files, opens a shell or calls out.

## Architecture

- `injscan/client.py`: HTTP layer. Loopback only, path scope, delay, measures response time.
- `injscan/crawler.py`: follows links and parses forms into injection points.
- `injscan/payloads.py`: the harmless payloads and engine fingerprints.
- `injscan/checks.py`: reflected command injection, time based command injection, SSTI and error leak checks.
- `injscan/scanner.py`: workflow (crawl, baseline, checks, mapping, score, sort).
- `injscan/report.py`: terminal, JSON and HTML output.
- `injscan/cli.py`: argparse command line.
- `config.yaml`: delay, time based settings, weights and the OWASP/CWE/WSTG mapping.
- `lab/app.py`: Flask lab. It has a **fake shell written in Python** that only knows ping, nslookup, echo, sleep, id, whoami and uname, so nothing is ever executed on your machine. Templates run in Jinja2's sandbox.

## How to run

```bash
git clone https://github.com/Satish-R01/WAPT-Projects.git
cd WAPT-Projects/03-Command-Injection-SSTI-Tester
pip install -r requirements.txt
python -m lab.app 5003 &
python -m injscan http://127.0.0.1:5003 -o output
python -m injscan http://127.0.0.1:5003 --only ssti --json
python -m injscan http://127.0.0.1:5003 --no-time --delay 0.1
```

Options: `-c` other settings file, `--only cmdi|ssti`, `--no-time` skip the slow sleep tests, `--delay` seconds between requests, `-o` folder for report.json and report.html, `--json` print JSON.

## Example

The lab has 6 pages:

- `/tools/ping?host=`: joins the input into `ping -c 1 <host>` and shows the output.
- `/tools/dns?domain=`: blocks `;`, `|` and `&` but not `$( )`, backticks or new lines, and hides the output (blind).
- `/tools/safe-ping?host=`: fixed, strict hostname pattern and no shell.
- `/greet?name=`: joins the name into the template text (SSTI).
- `/newsletter` form: the `title` field is joined into the template, the hidden `issue` field is not.
- `/greet-safe?name=`: fixed, the name is passed as a template variable.

```
Target: http://127.0.0.1:5003   points: 7   requests: 137   risk score: 100/100
Findings: 2 Critical, 2 High, 0 Medium, 2 Low, 2 Info

SEVERITY  METH  PATH                   PARAM   TYPE            EVIDENCE
Critical  GET   /tools/dns             domain  cmdi_blind      sleep 2: 2.00s, sleep 0: 0.00s, baseline 0.00s (checked twice)
Critical  GET   /tools/ping            host    cmdi_reflected  echo output 'RFPSEVHDTT' found: ...received, 0% packet loss RFPSEVHDTT
High      GET   /greet                 name    ssti            {{1717*2306}} evaluated to 3959402, engine looks like Jinja2
High      POST  /newsletter/preview    title   ssti            {{7779*9488}} evaluated to 73807152, engine looks like Jinja2
Low       GET   /greet                 name    template_error  HTTP 500 and error text names Jinja2
Low       POST  /newsletter/preview    title   template_error  HTTP 500 and error text names Jinja2
Info      GET   /tools/dns             domain  filter_seen     blocked separators: semicolon, and, pipe, or (bypassed)
Info      GET   /tools/safe-ping       host    filter_seen     blocked separators: semicolon, and, pipe, or, newline, subshell, backt
```

Both fixed pages give no real finding, and the hidden `issue` field is not flagged. The markers and numbers are random, so they change every run.

## What I'd check on a real test

- Is the input used in other places later (a second-order injection in a cron job or an export)?
- Can I get output another way, like an error message or a file in the web root, instead of time?
- Which template engine and version is it, and is the sandbox really on?
- Does a WAF block the payloads, and does URL encoding change that?

## Limitations

- Time based tests need a stable server, on a busy network they can miss or be slow.
- No out-of-band check (DNS or HTTP callback), on purpose, to keep everything local.
- No login, cookies or JSON bodies yet, only query strings and HTML forms.
- SSTI fingerprint knows only Jinja2 and Twig for the `{{ }}` style.

## Next steps

- Add JSON body and header injection points.
- Add login support with a session cookie.
- Add a local callback listener for out-of-band tests.

## Tests

```bash
pip install pytest
python -m pytest -q
```

The tests start the lab on port 5713 and use a 1 second sleep to stay fast.

Satish R - https://www.linkedin.com/in/cybersatish
