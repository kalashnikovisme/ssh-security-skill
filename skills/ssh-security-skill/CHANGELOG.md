# Changelog

## 2.0.0 - 2026-12-04

- MAJOR (SKILL.md section 0 changed: 0.6 statuses, 0.6a expanded, new 0.6b): quantum-strict is now enforced in code, not only described.
- New `scripts/policy_engine.py` + policy block in `data/algorithms.json` (single source of truth): per-component classification (KEX, host/user signature, CA, cipher, MAC), hybrid rule (both components must verify; never by name), fallback/downgrade, access-path map (IPv6, tunnels, bypass), deployment/backup transports, effective config, software, recovery, exceptions (explicit approval, scope server/environment/connection, expiry, compensating measures, public exposure needs its own approval). Statuses PASS/FAIL/UNKNOWN/BLOCKED/APPROVED_EXCEPTION/PARTIAL/NOT_APPLICABLE; security and operational status separate; stale sources never PASS.
- Fixed: `ssh-mldsa44-ed25519` is no longer "experimental/no PQ signature exists" (official in OpenSSH 10.6, CA use in 10.6p2); docs and `compat.py policy` contradicted the facts and could not accept a PQ host/user key.
- `negotiated.py`: user signature algorithm, host cert CA algorithm, forced `ControlMaster=no ControlPath=none`, `mux_reused`, `to_evidence()`; fixed `MAC: <implicit>` parsing.
- `safety_gate.py` forbids adding classical algorithms via `+` on the command line; `report_lint.py` checks matrix completeness and false "fully protected" claims.
- New `references/quantum-strict.md` (threat model, exceptions, isolation, tunnels, examples, dated sources, enforcement limits); README, ENFORCEMENT, templates updated. Net::SSH/libssh/Paramiko/Go PQ status recorded as unverified where not researched.
- Tests: 39 policy tests, 6 real-sshd integration tests (ML-KEM + ML-DSA hybrid host and user keys), 11 new evals.

## 1.0.0 - 2026-12-04

- MAJOR (safety policy 0.6a): Ed25519 and every classical public-key scheme (RSA, ECDSA) are classified as BROKEN by owner policy: High finding, FAIL, no "not broken today" softening. Honesty kept: the label is "broken (owner policy)" and no public attack is invented. `compat.py policy`, docs, README, tests and evals updated.

## 0.5.2 - 2026-12-04

- Less talk, more action: new brevity rules in SKILL.md section 2 (short replies, act first, no thinking out loud, no long explanations of what counts as fallback), target discovery from project config instead of asking for addresses, audit never blocked by the fallback question (asked once, one line, yes/no, only when a change is about to be proposed). Section 0 unchanged.

## 0.5.1 - 2026-12-03

- New mandatory connector: the hosting provider's web console (DigitalOcean Droplet Console and equivalents). The skill asks, in the same inventory step as GitHub Actions, how it connects (user, provider-managed key type such as `ecdsa-sha2-nistp256`), tells the user how to open it, and keeps it working (recorded as a provider-imposed dependency under the quantum-strict policy, PASS only after the user confirms console login).

## 0.5.0 - 2026-12-03

- The skill now MUST ask whether the user has fallback access (provider console / rescue mode) before any change of the main SSH; if not, it researches project-specific ways to get one and guides the user to set up and test it (`references/fallback-access-and-backup.md`).
- The skill now always offers a backup before the first change and routes it to `tramway-skill` (Ruby on Rails) or `kamal-deploy-skill` (other Kamal/Docker stacks).

## 0.4.0 - 2026-12-03

- **Soft migration** is now the first, recommended option whenever the installed OpenSSH cannot meet the policy; "stay on the current/vulnerable setup" is never offered (SKILL.md 0.6a, `references/soft-migration.md`).
- Runbook: parallel newer sshd on a free port, availability tests, generated client config for this computer (outside `~/.ssh`), guided inventory of users and services, per-connector update using safe commands (`gh`, etc.) or instructions, user confirmation of every connector, only then replacement of the old OpenSSH.
- New `integrations/connectors.md` (GitHub, GitLab, Kamal, Capistrano, Ansible, Terraform, Jenkins, other servers, backups, monitoring, tunnels, IDEs, webhooks, AI agents, people).
- `state_store.py`: replacing the old OpenSSH is blocked until the user confirmed the connector inventory and every `connector:*` check is PASS.
- `connections_summary.py` + gate rules: sshd logs and login history may only be read through an anonymizing summary.

## 0.3.0 - 2026-12-03

- New default owner policy **quantum-strict** (`SKILL.md` 0.6a): Ed25519, RSA, ECDSA and classical key exchange are not counted as protection against a quantum adversary; hybrids are judged by their post-quantum half only; "leave as is, it is safe" is never an end state. Reports stay truthful ("not broken today").
- `compat.py policy` applies the policy; `data/algorithms.json` gains `quantum_vulnerable` and `nist_pq_primitive` flags.
- Fixed advice that treated the classical half of a hybrid as protection and that said Ed25519 simply stays.
- New evals and tests for the policy.

## 0.2.0 - 2026-12-03

- Guided behaviour: the skill now leads step by step on its own and never opens with a goal questionnaire or menu; it asks only when blocked, one plain-language question at a time with a suggested default.
- Before any cryptography choice the skill explains every option for a non-technical reader (new `references/explain-for-non-experts.md`: decision format, glossary with analogies, pacing) and only then asks for a go/no-go on its recommendation.
- New eval and invariant tests cover this behaviour.

## 0.1.1 - 2026-12-03

- The skill now announces its version (`SSH Security Skill vX.Y.Z`, read from `VERSION`) at the start of every use.
- Repository workflow: every update bumps the version, reinstalls the skill locally and is pushed (AGENTS.md/CLAUDE.md).
- CI fixes: Python 3.9 job on `ubuntu-24.04`; POSIX file-mode assertion skipped on Windows.

## 0.1.0 - 2026-12-03

First release.

- `SKILL.md` with the non-negotiable rules inline: secret/key confidentiality, output safety, command transparency cards, scoped approvals, lockout prevention, honesty, untrusted-content (prompt injection) handling.
- Seven modes (Audit, Plan, Test, Upgrade, Verify, Rollback, Review) inferred from natural-language requests; gates enforced by `state_store.py`.
- References: security and privacy policy, audit checklist, cryptography, post-quantum readiness, compatibility, migration, testing (parallel sshd), rollback, user-only key operations, official sources.
- Integrations: Kamal, Net::SSH, SSHKit, Capistrano, GitHub Actions, Ansible, backups. Platforms: Ubuntu, Debian, Arch, Fedora, RHEL family, other.
- Templates for report, compatibility matrix, migration, test and rollback plans.
- Python 3 (stdlib only) helpers: `safety_gate`, `output_filter`, `probe`, `negotiated`, `compat`, `advisory`, `state_store`, `rollback_guard`, `report_lint`, `netssh_capabilities`, optional Claude Code hook `claude_hook`.
- 50+ unit/policy tests, 28 behavioural evals with a deterministic grader, integration tests against a real local `sshd` with synthetic keys, GitHub Actions CI.
