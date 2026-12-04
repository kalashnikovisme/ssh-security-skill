# Migrating to 3.0.0

## Why this is a MAJOR release

2.1.0 changed public contracts (the agent-facing evidence JSON became `schema: 3` and the old format was rejected) but was released as MINOR. Under the rules in `CONTRIBUTING.md` ("Public interfaces") that was a breaking change. The published 2.1.0 tag and history are NOT rewritten; 3.0.0 is the next correct number and it also breaks the contracts below.

## What breaks

| Interface | Before | 3.0.0 |
|---|---|---|
| Ledger records (`evidence.jsonl`) | no machine identity, no input fingerprints | every automatic record carries `scope.node`, `inputs`, `inputs_hash`; `assemble()` only uses records from the user-bound machine whose inputs still match |
| `evidence.assemble(..., config_hashes=)` | optional caller-supplied hashes | parameter removed; fingerprints are recomputed from `inputs` (a `fresh=` hook exists for tests only) |
| `evidence.collect_listeners` result | list of `host:port` strings | list of objects (`host, port, exposure, is_ssh, product, version, classical_kex_accepted, ...`) |
| `evidence.collect_software` result | `version_ok` = version >= policy minimum | client and each server judged separately; `version_ok` needs complete, recent advisory data (otherwise `None`/UNKNOWN) |
| Exception consent | `algorithm, scope, service, access_path, operations, ...` | additionally REQUIRED: `instance`, `exposure`, `grants` (per violation, no wildcards); `plan_record` is set by the registry |
| Operation consent | server, stage, plan hash, command | adds `plan_record` (the plan epoch), `service`, `instance`, `input_files_hash`; the plan hash alone no longer identifies a plan |
| `workflow_gate.py` | class from the approved stage name; gates from `state.json` | class from computed effects; unknown effects are denied as transitional; gates come from user consents in the ledger; `rollback.tested` evidence required |
| `consent.py grant` | `attest/measure/exception/...` | new `bind-node`, `gate`; `grant operation` needs `evidence.py plan-set` first |
| `rollback_guard.py` | `apply`, `restore` | new `prepare`, `verify` (writes evidence) |
| Reports | status split | `Enforcement level:` line required (`report_lint.py`) |
| `claude_hook.py` | exit code 1 on crash (non-blocking in Claude Code) | exits 2 with a deny |

## What happens to old data

- Old stores stay readable. **Nothing old is converted into trusted evidence.** Old records have no `inputs_hash`, so they are ignored; old exceptions have no `grants`, so they cover nothing; old operation approvals have no `plan_record`, so they never match.
- Re-collect (`evidence.py collect-*`), bind the machine once (`consent.py grant bind-node --server ALIAS`), record the plan (`evidence.py plan-set`), then re-approve.
- Anchors are created on the first append of 3.0.0 under `~/.local/state/ssh-security-skill/anchors` (or `SSH_SECURITY_ANCHOR_DIR`). Restoring an older copy of a store afterwards is reported.

## Not changed

`SKILL.md` section 0 and the quantum-strict policy are unchanged and not weakened.
