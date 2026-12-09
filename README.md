# WAPT-Projects

Web application pentesting tools I build while learning OWASP Top 10 and bug bounty. Each folder has its own README, a small lab app and tests. Use only on targets you have permission to test.

| No. | Project | What it does | OWASP |
|---|---|---|---|
| 01 | [Access Control Matrix Tester](./01-Access-Control-Matrix-Tester) | Logs in as many roles, tests every endpoint as each role and finds missing auth, role escalation, IDOR and method tampering. | A01 |
| 02 | [File Upload Vulnerability Tester](./02-File-Upload-Vulnerability-Tester) | Finds upload forms, sends harmless test files (.phtml, double extension, html, svg, ../ name, big file) and checks how the server stores and serves them. | A04, A03 |
| 03 | [Command Injection and SSTI Tester](./03-Command-Injection-SSTI-Tester) | Crawls every input, proves command injection with echo output or a time delay (and filter bypass), finds template injection with maths payloads and fingerprints the engine. | A03, A05 |
| 04 | [Broken Authentication and Session Tester](./04-Broken-Authentication-Session-Tester) | Tests a local login for user enumeration, weak cookie flags, guessable session ids, session fixation, logout that does not log out, no lockout and predictable reset tokens, and proves the fix on a second route set. | A07 |
| 05 | [API Mass Assignment and Data Exposure Tester](./05-API-Mass-Assignment-Tester) | Sends privileged fields (role, is_admin, balance) to a local lab API, reads the profile back to prove what was saved, finds password hashes in user lists, hidden fields in the spec and order changes across users, and proves the fix on a second route set. | A01, A04, A05 |
| 06 | [Race Condition and Business Logic Tester](./06-Race-Condition-Business-Logic-Tester) | Fires parallel requests at a local lab shop to prove coupon reuse and double spending, then tests negative amounts, client-side prices and skipped payment steps, and compares with a fixed copy. | A04 |
| 07 | [Path Traversal and LFI Tester](./07-Path-Traversal-LFI-Tester) | Climbs a payload ladder (plain, nested, encoded, double-encoded, absolute path, NUL byte) on a local lab app's file endpoints and proves a zip slip write, then compares with a fixed copy. | A01 Broken Access Control (CWE-22) |
| 08 | [CORS Misconfiguration Tester](./08-CORS-Misconfiguration-Tester) | Sends crafted Origin headers to a local lab, finds reflected, null, prefix/suffix-bypass and wildcard CORS trust, proves data leak and checks the fix. | A05:2021 Security Misconfiguration |
| 09 | [Host Header and Cache Poisoning Tester](./09-Host-Header-Cache-Poisoning-Tester) | Sends canary Host and X-Forwarded-Host headers to a local lab and proves password reset poisoning, web cache poisoning, header reflection, Host-based redirects and virtual host access bypass, with a fixed version to compare | A05:2021 Security Misconfiguration, A07:2021 Authentication Failures, A01:2021 Broken Access Control |
