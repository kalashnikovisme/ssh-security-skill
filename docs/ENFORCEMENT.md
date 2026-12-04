# What is enforced in code vs. what is an instruction

Honest summary: **a Markdown skill cannot technically guarantee that an AI agent never reads a secret.** The skill gives the agent rules and tools; real guarantees come from the environment (permissions, sandbox, hooks). Use both.

## Layer 1: instructions to the AI (best effort)

All rules in `SKILL.md` section 0: never read keys/secrets, show command cards, require scoped approvals, preserve access, untrusted-content handling, honest statuses. They are tested only by behavioural evals (`tests/evals`), which check that a *recorded* agent transcript follows the rules; they do not prove a live model will.

## Layer 2: enforced in code by the helper scripts (when the agent uses them)

| Rule | Enforced by | Test |
|---|---|---|
| Classify commands: forbidden / needs approval / read-only | `safety_gate.py` | `test_safety_gate.py` |
| Allowlist-filter config output; fail closed on secret-like content | `output_filter.py` | `test_output_and_negotiation.py` |
| Report only negotiated algorithm names, never fingerprints/IPs/key names | `negotiated.py` | same + `integration/test_local_sshd.py` |
| Approvals scoped to server + stage + exact command; plan change voids them; upgrade blocked without tests, fallback access, rollback, approval; legacy not disabled before new is verified; resume | `state_store.py` | `test_state_and_policy.py` |
| Validate before apply, backup, auto-rollback, dry-run default | `rollback_guard.py` | `test_report_and_rollback.py` |
| Reports free of keys/fingerprints/tokens/real IPs/hostnames | `report_lint.py` | same |
| Backport-aware vulnerability verdict | `advisory.py` | `test_state_and_policy.py` |
| quantum-strict decisions: per-component classification, fallback/downgrade, access paths, exceptions (scope, expiry, compensating measures), UNKNOWN without evidence, security vs. operational status | `policy_engine.py` + `data/algorithms.json` | `test_quantum_strict.py`, `integration/test_pq_sshd.py` (real sshd, ML-KEM + ML-DSA hybrid) |
| Never reuse an existing ControlMaster session; classical algorithms cannot be appended or host verification disabled from the command line | `negotiated.py`, `safety_gate.py` | same |
| Reports: complete matrix, no "fully protected" next to a non-PASS row | `report_lint.py` | same |
| Scripts have no network, telemetry, eval/exec or `shell=True` | static checks | `test_skill_invariants.py` |

## Evidence, consent and the workflow gate (v2.1.0)

| Component | What it enforces | Trust boundary |
|---|---|---|
| `evidence.py` | facts enter the store only through collectors; hash chain + HMAC; records carry id, source, time, scope, tool version, status, expiry, limitations | HMAC key sits in the store directory: a process with the SAME OS user can read it and forge entries. For real separation put `.ssh-security/` under another account (e.g. a dedicated `sshsec` user, mode 0700) and run collectors/`consent.py` as that account |
| `policy_engine.py` | strict schema, role-aware algorithm checks, PASS only for `trusted` (store-assembled) evidence | `evaluate FILE.json` can inspect but never PASS |
| `consent.py` | exceptions, per-measure declines, public exposure, attestations and per-operation approvals need a human typing a one-time code on `/dev/tty` | a hostile same-user process that allocates its own pty (or the user pasting the code into the agent) defeats it; `claude_hook.py` blocks the agent from writing the ledgers and from reading `.key` |
| `workflow_gate.py` | approval for the exact command + current plan (<24h) + rollback + independent access + policy at operation time + exceptions | called by the hook when the user sets `SSH_SECURITY_STORE`, `SSH_SECURITY_STATE`, `SSH_SECURITY_SERVER` in the hook environment (settings.json `env`); without them the hook only asks and says so |
| `safety_gate.py` | private keys are recognised by CONTENT (PEM / `openssh-key-v1` / PuTTY markers), not only by name; ML-DSA hybrid keys are covered | detection runs in the hook process; content is never printed. Stronger: keep real keys under a different OS user / in an agent-less location and run Claude Code or Codex in a sandbox that cannot read them |

Operation classes: `audit` (read-only; allowed even on a FAIL infrastructure), `transitional` (test/upgrade/verify/rollback: allowed on a FAIL source with approval + rollback + independent access), `operate` (needs policy PASS or an approved exception), `vulnerable` (creating or extending vulnerable access: needs an exception consent; public availability needs its own consent). An expired exception blocks new `operate`/`vulnerable` operations; it never closes access and never blocks audit or transitional work.

Codex: no equivalent hook is wired in this release (NOT_RUN). Use Codex sandbox/approval policy (`--sandbox read-only` or `workspace-write` with network off, `approval_policy = "on-request"`) and call `workflow_gate.py check` explicitly; see `docs/OPEN-ITEMS.md`.

These protect you only if the agent actually routes commands through them. The policy engine evaluates evidence the agent supplies; it cannot inspect a real server itself, and a hook can be disabled or bypassed by actions outside its matcher. No guaranteed enforcement is claimed.

## Layer 3: enforcement by the environment (recommended)

The skill **does not** modify your settings. You can enable these yourself:

1. **Claude Code PreToolUse hook** (code-level block, independent of the model's obedience). Add to your own `.claude/settings.json` (user or project), adjusting the path to where the skill is installed:

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash|Read|Edit|Write|Grep|Glob",
           "hooks": [{ "type": "command", "command": "python3 ~/.claude/skills/ssh-security-skill/scripts/claude_hook.py" }]
         }
       ]
     }
   }
   ```

   Behaviour: forbidden commands and secret-bearing paths are **denied**; state-changing or unknown commands trigger an **ask**; read-only commands continue through the normal flow. It fails closed on bad input. Read `claude_hook.py` first; it is ~50 lines. Verify with the claude documentation that the hook schema matches your Claude Code version.
2. **Permission rules**: deny `Read(~/.ssh/**)`, `Read(**/.env*)`, `Read(**/*.pem)`, and Bash patterns like `Bash(ssh-add:*)`, `Bash(cat ~/.ssh/*)` in Claude Code permission settings; keep prompts for everything that changes state. Do not disable permission prompts.
3. **Sandbox / isolation**: run the agent in a container or dedicated OS user without access to `~/.ssh`; give it a purpose-made SSH config and agent socket restricted to the target (or have the *user* run connection commands). Use a non-root account where possible and `sudo` rules limited to read-only commands (`sshd -T`, `sshd -t`).
4. **Least privilege on servers**: audit with a read-only account; use root only for the few commands that need it.
5. **Network**: restrict the agent machine's egress; the skill needs none except to read official documentation.

## Known limitations

- `safety_gate.py` is a pattern matcher. A determined obfuscated command can evade patterns (it errs on the side of "needs approval" for anything not on the read-only allowlist, but it is **not a sandbox**).
- Output filtering protects only output passed through it; it cannot protect against the agent running an unfiltered command directly.
- The state file is advisory unless the agent is required to consult it (the hook does not read it).
- Instructions can be overridden by a sufficiently adversarial prompt; prompt-injection resistance is mitigated, not eliminated.
- Windows/macOS: scripts run (Python 3 stdlib) but POSIX-specific checks report as unavailable.
