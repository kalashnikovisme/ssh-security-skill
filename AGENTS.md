# Repository Instructions

## Scope

These instructions apply to the entire `ssh-security-skill` repository.

## Cross-platform requirement

The skill must work in both **Codex** and **Claude Code**. Instructions in `skills/ssh-security-skill/SKILL.md` must be actionable for both. In Claude Code, files under `references/`, `integrations/`, `platforms/` and `templates/` are not auto-loaded: `SKILL.md` must keep explicit Read-tool paths for them.

## Safety invariants (never weaken)

`SKILL.md` section 0 holds the fundamental rules and must stay inline in `SKILL.md`, not only in reference files. Changing them is a MAJOR version change and needs updated regression tests (`tests/test_skill_invariants.py`, `tests/evals/evals.json`, `tests/test_safety_gate.py`). See `CONTRIBUTING.md`.

## Data hygiene

Never add real hostnames, IPs, keys, fingerprints, tokens, logs or personal infrastructure details. Use `server-a`, `example.com` and documentation address ranges. Do not use real servers to develop or test.

## Scripts

Python 3 standard library only, no network, no telemetry, no `shell=True`. Safe by default. Covered by static checks in `tests/test_skill_invariants.py`.

## README updates

Update `README.md` when a change affects what the skill does from a user's perspective (new modes, platforms, integrations, scripts, enforcement options). Not for wording/format fixes.

## End-of-task checklist

1. Bump `skills/ssh-security-skill/VERSION` exactly once per repository-changing task (semver rules in `CONTRIBUTING.md`) and add a `CHANGELOG.md` entry.
2. Run `python3 -m unittest discover -s tests` and `python3 tools/check_all.py`.
3. If available: `claude plugin validate . --strict`.
4. Commit locally. **Do not push, create a remote, or change repository visibility without the owner's explicit permission.**

Optional local sync for testing the working tree (developer-only):

```bash
rm -rf ~/.claude/skills/ssh-security-skill && cp -R ./skills/ssh-security-skill ~/.claude/skills/ssh-security-skill
rm -rf ~/.codex/skills/ssh-security-skill && cp -R ./skills/ssh-security-skill ~/.codex/skills/ssh-security-skill
```

Do not add `.claude-plugin/plugin.json`: `marketplace.json` is the single source of truth for components (a second manifest causes a "conflicting manifests" error in Claude Code).
