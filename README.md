# WAPT-Projects

Web application pentesting tools I build while learning OWASP Top 10 and bug bounty. Each folder has its own README, a small lab app and tests. Use only on targets you have permission to test.

| No. | Project | What it does | OWASP |
|---|---|---|---|
| 01 | [Access Control Matrix Tester](./01-Access-Control-Matrix-Tester) | Logs in as many roles, tests every endpoint as each role and finds missing auth, role escalation, IDOR and method tampering. | A01 |
| 02 | [File Upload Vulnerability Tester](./02-File-Upload-Vulnerability-Tester) | Finds upload forms, sends harmless test files (.phtml, double extension, html, svg, ../ name, big file) and checks how the server stores and serves them. | A04, A03 |
