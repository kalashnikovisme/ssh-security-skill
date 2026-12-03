# Testing before any production change

No change to the main SSH service until tests pass. Never use real user keys or real servers for developing this skill; for target testing the SSH client uses the user's real keys without exposing them.

## Environments (in order of preference)

1. Isolated: container/VM with throwaway synthetic keys (what this repo's CI does).
2. Staging or temporary VM.
3. Parallel sshd on the production host (approval required).
4. Never: experiments on the only production sshd.

## Parallel sshd recipe (approval needed for every state-changing step)

Choose a free port (check first: `ss -ltn` read-only). Separate: config file, host keys, `AuthorizedKeysFile`, `PidFile`, process management (a one-off unit or foreground process), **no autostart** until the experiment ends. Restrict reachability: loopback with a temporary SSH tunnel, or a firewall rule limited to the user's own address. Minimum permissions: `AllowUsers <test account>`, no forwarding, no root login. The user creates keys and authorization files themselves.

Validate before start with the target version's own checker: `sshd -t -f /path/to/test_config` (run the *new* sshd binary for a new version). Do not touch the existing service while the new one is under test. Tear down at the end (user-approved), restore firewall.

## Required test matrix

| ID | Test | Expected |
|---|---|---|
| existing_method_connect | Connect the current way | PASS |
| new_method_connect | Connect the new way | PASS |
| server_auth | Host key verified, StrictHostKeyChecking on | PASS; changed key = STOP |
| kex_negotiated | `negotiated.py` shows intended KEX | matches plan |
| remote_command_exit_codes | Run `true`/`false`, check exit codes | 0 / 1 |
| scp_sftp | Transfer a synthetic file both ways | PASS |
| integrations | Each matrix row via its real library, not just `ssh` | PASS or documented gap |
| tunnels | If used | PASS |
| ci | CI job using SSH, on a test target | PASS |
| negative_algorithms | Forbidden KEX/cipher/host key rejected | rejected |
| negative_auth | Disallowed auth methods rejected | rejected |
| no_fallback | No unplanned classical fallback on the test service | none |
| unsupported_client | Old client fails cleanly with a clear error | clean failure |
| backup_restore | Backup tool over SSH, restore test data | PASS |
| deploy_dry_run | Tool's dry-run/`--check` where supported | PASS (not proof of a real deploy) |
| fallback_access | Backup access works | PASS |

Record each in `state_store.py record <server> <id> <STATUS>`. `can-enter <server> upgrade` lists blockers.

## Negative tests specifics

Force a client to offer only a disallowed algorithm (`-o KexAlgorithms=...`, only options the helper allows) and expect "no matching ... found". Try password auth where disabled. Try a client without the required factor. A negative test that "passes" the connection is a FAIL.

## Data

Synthetic only: throwaway keys, test accounts, dummy files. Do not use production data for transfer or backup tests.

## Skill's own tests

`python3 -m unittest discover -s tests` (unit + policy), `python3 -m unittest discover -s tests/integration` (real local sshd with synthetic keys).
