# Contributing

Thanks for helping make SSH hardening safer. The project's top priority is the user's safety: **confidentiality, transparency, backward compatibility and the ability to recover access come before automation.**

## Ground rules

1. **Never weaken `SKILL.md` section 0** (secrets, output safety, transparency, approvals, lockout prevention, honesty, untrusted content). Weakening is a breaking change (MAJOR) and needs maintainer sign-off. The invariants test `tests/test_skill_invariants.py` will fail when required text disappears; do not "fix" it by deleting the check without a reviewed rationale.
2. **Any change to safety policy needs regression tests**: update `safety_gate.py` cases, add/adjust evals in `tests/evals/evals.json` (a `good` trace that passes and a `bad` trace that must be caught), and invariants.
3. **Only synthetic data.** No real hostnames, IPs, keys, fingerprints, tokens or logs, anywhere (code, tests, docs, issues). Use `server-a`, `example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`. Tests use throwaway keys generated at test time.
4. **Scripts**: Python 3 standard library only (3.9+ syntax), small, readable, no network, no telemetry, no `shell=True`, no `eval`/`exec`. Safe by default (dry run, allowlists, fail closed).
5. **Facts in docs are dated and sourced.** No hard-coded "latest version" claims as truth; label snapshots with a date and "re-verify".

## Development

```bash
python3 -m unittest discover -s tests              # unit, policy, evals, integration (sshd tests skip if OpenSSH is absent)
python3 tools/check_all.py                         # structure, links, markdown, secret scan, report lint
```

Heavier integration tests: `.github/workflows/integration.yml` (manual, releases, and when integration-relevant paths change).

## Updating sources and recommendations (maintenance mechanism)

At least quarterly and on every OpenSSH release:

1. Re-read the OpenSSH release notes and security page, IETF/NIST PQC status, distro advisories (`references/official-sources.md`).
2. Update dated snapshots (`references/post-quantum.md`, `data/algorithms.json` `_reviewed`) and note changes in `CHANGELOG.md`.
3. Re-run the full test suite.

## Adding an algorithm

Add it to `skills/ssh-security-skill/data/algorithms.json` with `category`, `class` (standardized / implemented-draft / production / acceptable / legacy / deprecated / broken-in-practice / removed / experimental), `pq`, and a note citing why. Unknown stays `unknown`. Experimental algorithms must never be in `stable_classes`. Add a test in `tests/test_state_and_policy.py`.

## Adding a platform

Create `platforms/<name>.md`: support status source, package/version/origin commands, security tracker and backport model, config layout (drop-ins, first-match), service names, crypto-policy specifics, firewall. Link it from `SKILL.md` section 3 and add its commands to the `safety_gate.py` read-only allowlist **only** if they are read-only.

## Adding an integration

Create `integrations/<name>.md`: which SSH client/library it really uses, how to find its version and algorithm table safely, risks, safe test ladder, matrix row, compensating controls. Never instruct reading secrets.

## Releasing

1. Bump `skills/ssh-security-skill/VERSION` (semantic versioning: PATCH wording/fixes, MINOR new workflows/scripts/platforms/integrations, MAJOR breaking or any safety-policy change).
2. Add a `CHANGELOG.md` entry.
3. `python3 -m unittest discover -s tests && python3 tools/check_all.py`
4. If the Claude CLI is available: `claude plugin validate . --strict`.
5. Reinstall locally and push (see `AGENTS.md`). Tag `vX.Y.Z` and publish a release (maintainers only). The integration workflow runs on release.

## Pull request checklist

- [ ] No weakening of section 0; invariants/evals updated if policy changed
- [ ] Synthetic data only; `python3 tools/check_all.py` passes
- [ ] Tests added; README updated if user-visible behaviour changed
- [ ] VERSION and CHANGELOG updated
