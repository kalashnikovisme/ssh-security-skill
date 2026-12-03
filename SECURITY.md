# Security policy

## Reporting a vulnerability

Please report privately through GitHub's "Report a vulnerability" (Security Advisories) on this repository once it is published. If that is unavailable, open an issue titled "Security contact request" **without details** and a maintainer will arrange a private channel. Do not post exploit details, real keys, real hostnames or real logs in public issues.

In scope: ways a skill instruction, script, template or example could cause an AI agent to read or leak keys/secrets, run an unapproved state-changing command, bypass host-key verification, lose the user's access, or follow injected instructions; bugs in `safety_gate.py`, `output_filter.py`, `report_lint.py`, `state_store.py`, `rollback_guard.py`, or the optional hook.

Out of scope: vulnerabilities in OpenSSH or other third-party software (report upstream); vulnerabilities that need a compromised user machine.

Expected response: acknowledgement within 7 days; fix and advisory coordinated with the reporter.

## Security model in one paragraph

The skill is Markdown instructions plus small helper scripts. Instructions are **not** a technical guarantee: a model can misbehave. What is enforced in code, what is only instructed, and how to add real sandboxing/permissions are documented in [docs/ENFORCEMENT.md](docs/ENFORCEMENT.md). Do not rely on the skill alone to protect secrets: restrict the agent's file access and tool permissions too.

## Supported versions

Only the latest release receives fixes while the project is pre-1.0.
