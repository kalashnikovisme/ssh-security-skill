# What is enforced, by whom, and against what

**A Markdown skill cannot guarantee that an AI agent never reads a secret or never runs a command.** Guarantees come from the environment. 3.0.0 therefore reports the enforcement level as its own axis, next to (never merged with) the cryptographic status.

Layers: (1) **instructions to the AI** (`SKILL.md`, best effort); (2) what is **enforced in code** by the helper scripts when they are used (table below); (3) the environment (permission settings, a sandbox, a hook, an isolated enforcer). The safety gate is a pattern classifier and **not a sandbox**.

## The three levels

Reports must print `Enforcement level: ...` (`report_lint.py` fails a report without it). The level is **derived by inspection** (`scripts/enforcement_status.py`); the agent cannot pass it in.

| Level | Meaning | The agent CAN still |
|---|---|---|
| `ADVISORY` | Rules are instructions plus helper scripts the agent chooses to run. Nothing blocks a bypass. | do anything its OS user can |
| `HOOK_ENFORCED` | A PreToolUse hook running `claude_hook.py` with the workflow gate configured (`SSH_SECURITY_STORE/STATE/SERVER`) was found. Denies forbidden commands, secret paths and operations the gate refuses. Reported "(managed)" only if configured in a root-owned managed settings file. | use a tool the matcher does not cover, edit user-level settings (unless managed), run outside the harness, and, as the same OS user, read the ledger key |
| `ISOLATED_ENFORCEMENT` | The decision-maker is a different OS user the agent cannot read or signal; approvals need a TOTP code the agent never sees; only typed, re-checked operations are executed (`docs/ISOLATED-ENFORCEMENT.md`). | nothing the OS user boundary forbids. Not stopped: root, kernel bugs, your own account, a human who pastes a code to the agent |

Never write "guaranteed", "cannot be bypassed" or "enforced" about `ADVISORY` or `HOOK_ENFORCED`.

## Official capabilities of the agents (researched 2026-12-04; text read through a summarising fetch tool, so verify wording at the URL)

| | Claude Code | Codex CLI |
|---|---|---|
| Deny hook | `PreToolUse`: `hookSpecificOutput.permissionDecision` allow/deny/ask/defer; exit code **2** blocks, any other non-zero exit does NOT (https://code.claude.com/docs/en/hooks.md) | hooks (`PreToolUse`, `PermissionRequest`, ...) in `hooks.json`/`config.toml`/`requirements.toml`; deny via `permissionDecision:"deny"` or exit 2. Docs: "Treat tool hooks as a useful guardrail, not a complete enforcement boundary"; hosted tools such as WebSearch do not trigger `PreToolUse` (https://learn.chatgpt.com/docs/hooks) |
| Admin-forced config | `/etc/claude-code/managed-settings.json` (Linux), precedence managed > CLI > project > user; `allowManagedHooksOnly`, `disableBypassPermissionsMode` (https://code.claude.com/docs/en/settings) | `/etc/codex/requirements.toml` (`allowed_sandbox_modes`, `allowed_approval_policies`, `allow_managed_hooks_only`, `[rules]` prompt/forbidden only); `/etc/codex/hooks.json` (https://learn.chatgpt.com/docs/enterprise/managed-configuration) |
| Sandbox | Bash only, bubblewrap/Seatbelt, off by default; docs: not a complete isolation boundary | `read-only` / `workspace-write` (default) / `danger-full-access`; network off by default in workspace-write; bwrap+seccomp on Linux |
| Command rules | permission rules deny > ask > allow; docs: not a security boundary for argument patterns | Starlark `prefix_rule` in `~/.codex/rules/`; most restrictive wins |
| External executor | no documented "MCP-only" mode; partial: deny `Bash`, `--tools`, managed MCP | MCP allowlist in `requirements.toml` |

Consequences implemented: `claude_hook.py` now **fails closed on any error** (exit 2 + deny; before 3.0.0 a crash exited 1, which Claude Code treats as non-blocking, so the command ran). The same hook JSON shape is documented for Codex, so the script can be wired into a Codex `PreToolUse` hook, but **that wiring was not tested against a live Codex** (NOT_RUN): the Codex tool names and matcher semantics were not verified. Templates (not installed, not live-tested): `docs/examples/claude-managed-settings.example.json`, `docs/examples/codex-requirements.example.toml`. The skill never edits your settings.

Per agent, the only mode that does not rely on the agent's tool harness is `ISOLATED_ENFORCEMENT` (the enforcer is reached over a socket owned by another user; run the agent in its sandbox so it has no other path to the target files).

## What the code enforces (when the helper scripts are used)

| Rule | Where | Tests |
|---|---|---|
| Command classes forbidden / needs approval / read-only | `safety_gate.py` | `test_safety_gate.py` |
| Allowlist filter of config output; negotiated algorithm names only | `output_filter.py`, `negotiated.py` | `test_output_and_negotiation.py`, integration |
| Quantum-strict matrix, role-aware, UNKNOWN without evidence | `policy_engine.py` | `test_quantum_strict.py`, `integration/test_pq_sshd.py` |
| **Effects, not labels** (3.0.0): what a command would change, from parsed arguments and the candidate config versus the current one; unknown effects are never "transitional" | `operations.py`, `workflow_gate.py` | `test_enforcement_v3.py` |
| **Per-violation exceptions** (3.0.0): server, environment, service, sshd instance, plan record, algorithm + purpose, principal/Match scope, interface + port, setting + value, exposure checked against the LIVE listener table, every compensating measure holding now | `exceptions.py` | same |
| **Evidence belongs to one machine, one instance, one certificate** (3.0.0): keyed machine id + user binding; records of other nodes are rejected; per-listener paths; CA evidence tied to the certificate id | `evidence.py`, `inventory.py` | same + `integration/test_two_sshd_inventory.py` |
| **Evidence is fresh** (3.0.0): each record stores fingerprints of its inputs (config + includes, binaries, listener table, `ssh -G`, `ssh -V`) re-computed at use; changed input = stale = UNKNOWN; future-dated records ignored | `evidence.py` | same |
| **Ledger** (3.0.0): exclusive lock, fsync, torn-write recovery, external anchor against a restored old copy or deleted ledger | `evidence.py` | same |
| **Plan epochs** (3.0.0): approvals and gates bind to the plan RECORD id; returning to an old plan hash does not revive old approvals; approvals bind to the candidate file content | `evidence.py plan-set`, `consent.py`, `workflow_gate.py` | same |
| **Tested rollback** (3.0.0): `rollback_guard.py verify` rehearses restore and writes evidence tied to the target's fingerprint; the gate needs it, not a flag in `state.json` | `rollback_guard.py` | same |
| Backport-aware vulnerability verdict, client and each running server judged separately, advisory data must be complete and recent for "patched" | `advisory.py`, `evidence.collect_software` | same |
| Per-claim source freshness for implementation support claims | `sources.py`, `data/implementations.json` | same |
| Scripts: no network imports, no eval/exec/shell=True | static checks | `test_skill_invariants.py` |

## Ledger and trust boundary, honestly

- The HMAC chain detects edits, reordering and truncation by something that lacks the key; it does **not** protect against a process that has the key (same OS user). The external anchor detects a restored old copy only if the anchor itself was not rewound: same-user = rewindable. `ISOLATED_ENFORCEMENT` moves both key and anchor to another account.
- `consent.py` on `/dev/tty` proves a human only against an agent that cannot allocate its own pty. In isolated mode the proof is the TOTP code.
- Collectors trust the local `ssh`, `sshd`, `ss`, `ssh-keyscan` and `/proc`. Firewalls, cloud security groups, VPNs, other network namespaces and containers are invisible to the host and enter only as user attestations, reported as such.
- `inventory.py` finds listeners by asking every local TCP listener for an SSH banner; it cannot see SSH on Unix sockets (counted, not classified), in other namespaces or containers (an attestation is required).
- Collection for a REMOTE server is not implemented: evidence is local, bound to the node the user confirmed; any other alias is UNKNOWN.
- TOCTOU: the gate re-fingerprints approved input files and evidence at check time; the enforcer re-checks immediately before executing. Between a check and execution by a different tool (advisory/hook modes) a change is still possible; postconditions (`workflow_gate.py post`) and fresh evidence catch it afterwards. No lock covers a file edited by another process while `rollback_guard.py apply` runs.

## Layer 3: recommended environment setup (yours to apply)

1. Hook (user-level, `~/.claude/settings.json`) or managed (root-owned) as in `docs/examples/`; set the three `SSH_SECURITY_*` variables in the settings `env` so the gate is active.
2. Run the agent in its sandbox with the store and `.ssh-security/` unreadable.
3. For real separation use `ISOLATED_ENFORCEMENT`.
