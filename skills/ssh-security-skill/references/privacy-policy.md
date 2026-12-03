# Privacy policy

1. **Nothing leaves the machine without a reason the user knows.** No telemetry; scripts have no network code (checked in CI).
2. **Research queries are generic.** Search for "OpenSSH ML-KEM default", never for a hostname, IP, company, username or exact version string combined with infrastructure identity.
3. **Output discipline.** Prefer sanitized, allowlisted facts: `sshd -T | python3 scripts/output_filter.py`; `scripts/negotiated.py` instead of `ssh -v`. If safe output cannot be guaranteed, the user runs the command and reports only the sanitized outcome.
4. **Storage.** State files hold aliases, statuses and short notes only. They are mode 0600 and git-ignored. Raw outputs of sensitive commands are never saved. Backups of sensitive configs are made by the user or by local tooling (`rollback_guard.py` copies files without printing them).
5. **Reports.** Pseudonyms (`server-a`), documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), `example.com`. No keys, fingerprints, tokens, real hostnames, public IPs, usernames or personal data. Lint with `scripts/report_lint.py`. Never add real-server reports to Git automatically.
6. **If a secret reached the context anyway** (e.g. the user pasted it): do not repeat or use it; tell the user to treat it as compromised and rotate it themselves.
7. **Cloud / console / CI credentials** are never requested. The user checks console access and rescue mode themselves.
