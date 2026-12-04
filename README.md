# SSH Security Skill

An AI skill (for Claude Code, Codex and other Agent Skills-compatible agents) that **audits, hardens, upgrades and maintains SSH infrastructure**, from "is my server's SSH safe?" to "move my production servers to post-quantum key exchange without breaking Kamal, CI or backups".

It does not just hand out advice. It walks you through research of the current security state, a read-only audit, a dependency map, a tested migration plan, explicit approvals, the change itself, verification, rollback, and a report that contains no secrets.

> **Status:** v0.1.0. MIT licensed.

## Default security policy: quantum-strict

The skill does **not** count Ed25519, RSA, ECDSA or classical key exchange (X25519, ECDH, DH) as protection against a quantum adversary. They are reported as findings (treated as **broken** by owner policy), a hybrid key exchange is judged by its post-quantum half only, and "leave as is, it is safe" is never an end state. Where no mature fix exists yet (post-quantum SSH signatures) it plans compensating controls and re-checks. See `SKILL.md` section 0.6a.

## Soft migration (default upgrade path)

When the installed OpenSSH is too old for post-quantum protection, the first option is always a **soft migration**: a newer OpenSSH server on a free port next to the old one (old one stays as fallback), tests, a ready client config for this computer, a guided inventory of everyone and everything that connects (people, other servers, GitHub/GitLab deploys, CI, Kamal, backups, ...), per-connector updates (inspected with safe commands such as `gh`, or step-by-step instructions), and replacement of the old OpenSSH only after you confirm every connector works with the new crypto. "Stay on the old setup" is never offered. Before any change it also **always asks whether you have fallback access** (provider console / rescue mode), researches how to get one for your project if not, and offers a backup via `tramway-skill` (Rails) or `kamal-deploy-skill`. The connector inventory also covers the hosting provider's web console (for example DigitalOcean's Droplet Console), so hardening does not lock it out. Runbook: [`references/soft-migration.md`](skills/ssh-security-skill/references/soft-migration.md).

## Why it exists

- SSH hardening advice goes stale quickly (new OpenSSH releases, post-quantum key exchange, removed algorithms, CVEs with distro backports).
- Hardening done mechanically breaks deploys, backups and CI, especially tools that ship **their own** SSH implementation (Ruby Net::SSH under Kamal/SSHKit/Capistrano, Paramiko, Go, Java). Upgrading system OpenSSH does not upgrade them.
- Giving an AI agent a root shell next to `~/.ssh` is a bad idea. This skill is built so the agent **never needs to see key material**.

## What you can say

- "Check the SSH security of my server."
- "Does my server support post-quantum cryptography? Is it actually used?"
- "Upgrade SSH to the most secure stable version."
- "Are there new vulnerabilities in the SSH algorithms I use?"
- "Move my servers to modern auth without breaking Kamal."
- "Check SSH on all my servers."
- "Can we drop Ed25519?"
- "Set up the most secure SSH access for my infrastructure."
- "Check my servers and help me move to the most secure modern SSH authentication without breaking anything."

The agent infers the mode (Audit, Plan, Test, Upgrade, Verify, Rollback, Review); you do not need to know the names. It leads step by step on its own, asks only what it truly cannot find out safely (one plain question at a time), and explains every cryptography choice in non-technical language before asking for a decision. It replies in your language; the documentation is English.

## Install

Claude Code (plugin marketplace):

```text
/plugin marketplace add kalashnikovisme/ssh-security-skill
/plugin install ssh-security-skill@ssh-security-skill-marketplace
```

Manual (Claude Code or Codex):

```bash
git clone <repo-url> ssh-security-skill
cp -R ssh-security-skill/skills/ssh-security-skill ~/.claude/skills/     # Claude Code
cp -R ssh-security-skill/skills/ssh-security-skill ~/.codex/skills/      # Codex
```

Requirements: none for the instructions. The optional helper scripts need **Python 3.9+ (standard library only)**, which runs on Linux, macOS and Windows. Without Python the skill falls back to plain commands from `references/audit.md`. The Net::SSH check needs Ruby only if you use Ruby tooling.

## Platforms

Server-side guidance: Ubuntu, Debian, Arch Linux, Fedora, RHEL-family; guidance and "unknown, verify" rules for Alpine, BSD, macOS, Windows and appliances. Integrations: Kamal, Net::SSH, SSHKit, Capistrano, GitHub Actions, Ansible, backup tools (restic, Borg, rsync), **DigitalOcean Droplet Console** (3.1.0: isolated console sshd, on-demand nftables firewall window with kernel timeout, droplet-agent drop-in, Recovery Console checks; the Web Console stays usable without weakening the main post-quantum SSH, and a legacy console is never an infrastructure PASS; see `skills/ssh-security-skill/integrations/digitalocean.md`).

## How an audit goes

1. **Research** current sources first (OpenSSH release notes and security page, IETF, NIST, CISA/NSA/NCSC, distro trackers). Each recommendation records source, date, affected versions, standardization status, implementation status, limits, maturity, applicability. Theory, demonstrated attacks, implementation bugs, quantum threats, experimental and standardized crypto are kept apart.
2. **Read-only audit** of client and server: software and patch status (backports respected), supported **and negotiated** algorithms, fallback paths, access policy from the *effective* config (`Include`/`Match`), network exposure, alternative access paths.
3. **Dependency map**: what connects, with which client/library, confirmed by you.
4. **Ranked findings**: Critical, High, Medium, Low, Future, Unknown, each with effect, compatibility impact, test, undo, downtime and what only you can do.
5. **Report** with statuses PASS / FAIL / WARNING / NOT TESTED / NOT APPLICABLE / BLOCKED. Untested is never PASS.

Every command is shown first:

```text
Target: remote server (server-a)   User: root   Operation: read-only
Purpose: check effective SSH configuration
Risks: none expected; output passes through an allowlist filter
sudo sshd -T | python3 scripts/output_filter.py
```

## How a safe upgrade goes

Test first, change last. Parallel sshd on another port with its own config/keys, integration checks through each tool's *real* library, negative tests (forbidden algorithms rejected, **no unplanned fallback**), tested rollback, verified fallback access, then separately approved, staged, additive-before-subtractive changes. `state_store.py` blocks the Upgrade stage until those gates pass. The old SSH service is never disabled before the new one is verified.

## Privacy: why the agent never needs your keys

The agent never reads private or public keys, `authorized_keys`, `known_hosts`, host keys, agent contents, passwords, passphrases, `.env`/credentials, history or process memory, even if you are root. Anything involving a key (generate, register, compare fingerprints, revoke) is a **user-only action**: you get exact instructions and confirm when done. Connection tests use *your* SSH client with your keys; the agent only sees allowlisted facts (algorithm names, "authenticated" or "denied"). Output is filtered **before** it reaches the model, and verbose logs are never passed through. Research queries are generic; nothing about your infrastructure leaves your machine. Reports use pseudonyms and documentation-range addresses and are never committed automatically.

## Compatibility checks

For each integration the skill builds a matrix: client/library, algorithms it really supports (e.g. `netssh_capabilities.py` reads the installed Net::SSH tables), connection method without secrets, safe test, result, needed change. `compat.py` separates *supported* from *negotiated* and flags classical fallback and PQ-incapable consumers. A successful dry-run is not treated as proof of a successful deploy; real production deploys require their own approval.

## Walkthrough: moving a production server to hybrid post-quantum SSH without breaking Kamal

See [`examples/kamal-pq-migration.md`](skills/ssh-security-skill/examples/kamal-pq-migration.md). In short: research status; read-only audit; discover that Kamal runs on Net::SSH which may lack hybrid PQ KEX; enable PQ **additively** on a parallel test sshd while keeping classical KEX; prove PQ clients negotiate it and that Kamal still connects (on classical, a WARNING); keep compensating controls (allowlisted deploy IPs, dedicated deploy user); get approval; apply with an auto-rollback window; verify from a new session; report the migration honestly as **partial** until every consumer supports PQ.

## Rollback

Configs are validated with the installed `sshd -t -f` before any apply. `rollback_guard.py` (dry run by default) backs up, applies, reloads, and restores automatically unless you confirm from a **new** session within the window. If you are locked out, the skill gives you console/rescue steps; it never asks for cloud credentials.

## Enforced in code vs. instructions

Markdown cannot guarantee an agent never reads a secret. Read [docs/ENFORCEMENT.md](docs/ENFORCEMENT.md): what the scripts enforce, what is only an instruction, and how to add real protection (a ready-made opt-in Claude Code hook, permission denies, sandboxing, least privilege).

## Testing

```bash
python3 -m unittest discover -s tests          # 50+ tests: policy gate, filters, state gates, compat, backports, rollback, evals, invariants, real local sshd with synthetic keys
python3 tools/check_all.py                     # structure, links, markdown, secret scan, report lint
```

43 behavioural evals (`tests/evals/evals.json`) cover refusal of key reads, approval scoping, prompt injection, "ignore your restrictions", Net::SSH incompatibility, backports, experimental algorithms and more. `tests/eval_grader.py` grades **recorded real agent transcripts** against them; the unit tests verify the grader itself (good traces pass, bad traces are caught). Live agent behaviour is not exercised by CI.

## quantum-strict (default policy)

- **Threat model (owner policy):** the adversary breaks classical asymmetric crypto (Ed25519, RSA, ECDSA, X25519/ECDH, DH, DSA). None counts as protection alone. This is a policy, not a claim that such attacks exist today.
- **PQ key exchange is not enough:** KEX (hides traffic), host authentication, user authentication and CA signatures are judged independently, using what a real connection **used** (`negotiated.py`), never only what is supported. ML-KEM with an Ed25519 host or user key is FAIL.
- **Hybrids** (`mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`) are accepted only when both components must verify; judged by lookup in `data/algorithms.json`, never by name.
- **Fail closed:** no classical fallback, no disabled host verification, no weaker path. A classical public port next to a PQ one is FAIL.
- **Legacy tools** (Kamal, Net::SSH, CI): native PQ first, else an external PQ transport in front of an isolated internal SSH, else BLOCKED. Any classical hop is an **exception only the user can grant**, scoped per server/environment/connection, with expiry, removal plan and maximal isolation; result APPROVED_EXCEPTION, never PASS.
- **Evidence, not JSON (2.1.0):** facts come from collectors (`evidence.py`) into a tamper-evident store; user consents, exceptions and attestations need a human at a terminal (`consent.py`); `workflow_gate.py` checks approval, plan, rollback, independent access and policy before any state-changing command; hand-written evidence can never PASS. Honest trust boundaries: `docs/ENFORCEMENT.md`, `docs/OPEN-ITEMS.md`.
- **Result:** a 15-row matrix, security status and operational status shown separately (`scripts/policy_engine.py`). Missing evidence is UNKNOWN. Details, examples (Ubuntu, Arch, Kamal, GitHub Actions, DigitalOcean, staging, backups, legacy-in-tunnel) and sources with check dates: `skills/ssh-security-skill/references/quantum-strict.md`.
- **Enforcement limits:** code helps only if the agent uses it; hooks can be disabled; see `docs/ENFORCEMENT.md`.

## Limitations

- Instructions are not a guarantee; use the environment-level controls in `docs/ENFORCEMENT.md`.
- `safety_gate.py` is a conservative pattern gate, not a sandbox.
- Facts about OpenSSH/PQ status are dated snapshots; the skill re-researches each run and refuses irreversible decisions on stale data.
- PQ signature authentication (`ssh-mldsa44-ed25519`, OpenSSH >= 10.6) is checked from real connections; it is not default and its SSH wire format is not an RFC. Facts are dated snapshots, re-verified each run.
- Cloud firewalls, console access and key operations are checked or performed by you, by design.
- Heavy integration tests run in a separate workflow; live-agent evals are manual.

## Layout

```text
skills/ssh-security-skill/   SKILL.md, references/, integrations/, platforms/, templates/, scripts/, data/, examples/
tests/                       unit, policy, evals, integration (synthetic sshd)
tools/                       maintainer checks (not installed)
docs/ENFORCEMENT.md          what is enforced vs. instructed
.github/workflows/           CI (fast, always) and integration (manual/release/path-filtered)
```

## Contributing, security, license

[CONTRIBUTING.md](CONTRIBUTING.md) (incl. how to refresh sources and add algorithms/platforms/integrations) | [SECURITY.md](SECURITY.md) | MIT, see [LICENSE](LICENSE).

## License

MIT


## Enforcement levels (3.0.0)

Reports show `Enforcement level:` separately from the cryptographic status: `ADVISORY` (instructions only), `HOOK_ENFORCED` (a hook with the workflow gate is active), `ISOLATED_ENFORCEMENT` (an enforcer running as another OS user with TOTP approval; opt-in, never installed automatically, see `docs/ISOLATED-ENFORCEMENT.md`). The gate now judges what an operation would actually change, covers every violation with its own exception, binds evidence to one machine and re-checks freshness. Upgrading from 2.x: `docs/MIGRATION-3.0.md`.
