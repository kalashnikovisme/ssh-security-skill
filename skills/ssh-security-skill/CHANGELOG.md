# Changelog

## 3.1.0 - 2026-12-04

- MINOR (new integration and script; SKILL.md section 0 and quantum-strict are NOT weakened; no stored-data or CLI contract broken).
- New `integrations/digitalocean.md` (auto-loaded when DigitalOcean/`droplet-agent` is present): Droplet Console (browser SSH) vs Recovery Console (out-of-band, OS password login) kept strictly apart; confirmed architecture facts with sources; list of what is UNKNOWN; decision flow (native PQ first, then isolated console sshd); migration, daily JIT use, emergency recovery, real-droplet checklist.
- New `scripts/do_console.py`: `detect` (read-only, never touches the metadata service), `render` (dedicated console sshd config, `droplet-agent` systemd drop-in that keeps packaged arguments and sets `-sshd_port`/`-sshd_config`, closed nftables baseline in its own table, on-demand unit with `RuntimeMaxSec`, boot unit), `lint` (isolation, no weak algorithms, main sshd cannot accept the console user), `report` (console states; never an infrastructure PASS; a provider blog post is never evidence), `jit open|close|status|check-closed|end-sessions` (nftables sets with kernel timeout: default 5 min, hard TTL and total-window caps, no re-extension, serialised concurrent activation, forced close on firewall error or unverifiable window, closed after reboot, IPv4 and IPv6 separate, whole-provider ranges refused, expired exception forbids activation, close and end-sessions are distinct).
- `operations.py`: `do_console.py jit open` is a typed `open_firewall` violation (needs its own per-port exception; an agent cannot self-authorise it); close/status/end-sessions are restrictive or read-only. `policy_engine.py`: access paths with `jit: true` are FAIL without a valid exception, APPROVED_EXCEPTION with one, never PASS.
- Tests: `tests/test_do_console.py` (unit + gate), `tests/integration/test_do_console_real.py` (REAL nftables/conntrack/TCP in a private network namespace; REAL OpenSSH from the rendered config). Not tested: the real DigitalOcean Web Console, its proxy and browser SSH client (needs a Droplet; checklist in the integration doc). The user-key type `ecdsa-sha2-nistp256` is the owner's report, still to confirm.
- Docs: SKILL.md, README, connectors, migration, rollback, compatibility, security policy, quantum-strict, official sources, fallback access, examples, audit template.

## 3.0.0 - 2026-12-04

- MAJOR. 2.1.0 changed public contracts (evidence `schema: 3`, old format rejected) but was released as MINOR; the 2.1.0 tag is not rewritten. 3.0.0 is the correct next number and itself breaks stored-data and CLI contracts: see `docs/MIGRATION-3.0.md` and the new "Public interfaces" section of `CONTRIBUTING.md`. SKILL.md section 0 and the quantum-strict policy are NOT weakened.
- Defects of 2.1.0 fixed: transitional class was decided by the stage name (now by computed effects, `operations.py`; unknown effects are denied); any valid exception covered any violation (now per-violation grants bound to instance, service, plan record, algorithm+purpose, port, live exposure, all compensating measures, `exceptions.py`); evidence was attributed by caller-supplied server id (now keyed machine identity + user node binding, per-instance, per-listener, per-certificate); `config_hashes` was optional and unused (now input fingerprints recomputed at use; future-dated and stale records ignored); `version_ok` was "version >= minimum" (now client and each running server judged with `advisory.py` data; partial data = UNKNOWN); rollback/gates were flags in `state.json` (now user gate consents + `rollback.tested` evidence tied to the target, from `rollback_guard.py verify`); approvals survived returning to an old plan hash (now plan-record epochs, single use); user "no fallback" attestation could contradict observation (observation wins); `claude_hook.py` crash exited 1 = non-blocking (now exit 2 + deny).
- Ledger: exclusive lock, fsync, torn-write recovery, external anchor (detects restored old copy/deletion; same-user can rewind it: documented).
- New: `inventory.py` (all SSH listeners by banner, classical-KEX probe), `operations.py`, `exceptions.py`, `sources.py` + `data/implementations.json` / `guidance.json` / `advisories.json` (per-claim source+date), `enforcement_status.py` (ADVISORY / HOOK_ENFORCED / ISOLATED_ENFORCEMENT, required in reports), `enforcer/` (isolated enforcer daemon, TOTP approval, install/uninstall script; opt-in, never auto-installed), docs `ISOLATED-ENFORCEMENT.md`, `MIGRATION-3.0.md`, examples for managed Claude/Codex settings (not live-tested).
- Independent review by a separate agent context found 12 issues (collector command execution via `validate_cmd` and `Match exec`, package-option injection, unpinned rollback_guard, unbound rollback evidence, propose/approve TOCTOU, replayable approvals, anchor path/garble bypass, hostname spoofing in ListenAddress, `Include=` not fingerprinted, missing weakening keywords, ambiguous `--target`); all reproduced and fixed with regression tests (`ReviewRegressions*`). The reviewer read most but not all files (hook, status, inventory, advisory, install.sh not in depth).
- Tests: 362 unit, 31 integration (real two-sshd inventory, real containers measurement), 3 isolated (rootless namespace with real uids). Mutation: policy_engine 93.8% (16 survivors: mostly message text/duplicate guards, not individually analysed: see OPEN-ITEMS); new modules 94.8% / 76.6% / 66.3% before targeted pins were added; re-run after pins not repeated.
- NOT done: GitHub Actions run (needs owner repo), real-host enforcer install, live Claude/Codex behavior, complete advisory data, remote-server collection. See `docs/OPEN-ITEMS.md`.

## 2.1.0 - 2026-12-04

- Independent audit of 2.0.0 found false-PASS paths; fixed. Versioning: MINOR, not MAJOR: SKILL.md section 0 and the policy are unchanged, only enforcement is stricter. The agent-facing evidence JSON moved to `schema: 3` (old documents are rejected as INVALID_INPUT, i.e. fail closed).
- `policy_engine.py` rewritten: role-aware classification (`pq_safe(name, db, role)`; a KEX/signature/cipher/MAC in the wrong field is FAIL/UNKNOWN); separate hybrid rules (KEX: `combiner_binds_both`, signatures: `pq_component_verified_required`); transports are judged on cipher, MAC and CA too; empty/missing offer lists are UNKNOWN; client host/user lists required; the path map needs listener AND firewall proofs for IPv4 and IPv6 plus a user attestation (the `paths_complete` flag is ignored); PQ paths carry their own connection proof; future-dated or malformed `sources_checked` blocks PASS; missing certificate information is UNKNOWN (not "no certificate"); every authentication stage and the final success are checked (offered != accepted != performed; MFA stages; password/hostbased alone is FAIL); strict schema validation; internal errors fail closed; PASS requires verified-store evidence (`trusted`).
- `negotiated.py`: the signature algorithm is the one actually PERFORMED (`sign_and_send_pubkey: signing using`, OpenSSH `-vvv`), per stage; ciphers/MACs of both directions; ssh exit status required; remote stdout is never parsed and duplicated diagnostics (banner injection) become a conflict -> UNKNOWN; `mux_reused` no longer overwritten; ProxyJump/ProxyCommand reported as unproven; the CA signature algorithm comes only from `ssh-keygen -L` on the certificate (`evidence.py collect-cert-ca`).
- New `evidence.py` (collectors + HMAC hash-chained store; automatic vs user-confirmed categories; expiry; config-hash invalidation), `consent.py` (TTY-only registry for exceptions, per-measure declines, public exposure, attestations, per-operation approvals), `workflow_gate.py` (audit / transitional / operate / vulnerable); `claude_hook.py` calls the gate when `SSH_SECURITY_*` is configured.
- Exceptions: consent must exist in the ledger and match the exact exception digest (any change voids it); the issue date is set by the registry and never in the future; every compensating measure needs automatic evidence, a user attestation or a separately confirmed decline; public availability needs its own consent; expiry blocks new operations without cutting access.
- `safety_gate.py`: private keys recognised by content under any file name (ML-DSA hybrids included); ledgers and the integrity key protected; mutating `state_store.py` subcommands are no longer "read-only".
- `data/algorithms.json`: every entry has `roles` and `source`; hybrid properties explicit. Sources are citations, not re-fetched in this release.
- Tests: 192 unit tests (adversarial, exhaustive input mutation, seeded fuzz), 26 integration tests including real Net::SSH / SSHKit / Kamal through a PQ OpenSSH tunnel to an isolated classical sshd, and `tools/mutation_test.py` (code mutation score 92.7%).
- NOT done (see `docs/OPEN-ITEMS.md`): SSH-implementation research refresh, live Claude Code/Codex behavioural evals, GitHub Actions run, untrusted-container isolation test, Codex hook integration.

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
