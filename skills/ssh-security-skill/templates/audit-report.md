# SSH Security Report: <server-alias>

> Pseudonyms only. No keys, fingerprints, tokens, real hostnames, public IPs, usernames. Lint: `python3 scripts/report_lint.py <this file>`. Do not commit reports about real servers.

- **Audit date:** YYYY-MM-DD
- **Mode(s) run:** Audit / Plan / Test / Upgrade / Verify / Rollback / Review
- **Next audit recommended by:** YYYY-MM-DD (reason)

## Sources consulted

| Source | Date checked | Used for |
|---|---|---|
| <official URL> | YYYY-MM-DD | |

## Software

| Item | Client | Server | Origin | Patch status (backports considered) |
|---|---|---|---|---|
| OS and support status | | | | |
| OpenSSH | | | distro / vendor repo / source | patched / vulnerable / unknown |
| Crypto library | | | | |

## Algorithms

| Layer | Supported (server) | Supported (clients/libraries) | **Negotiated** | Class | PQ |
|---|---|---|---|---|---|
| KEX | | | | | |
| Host key | | | | | |
| User auth | | | | | |
| Cipher | | | | | |
| MAC | | | | | |

Fallback present: yes / no (details)

## Findings

| # | Severity (Critical/High/Medium/Low/Future/Unknown) | Finding | Evidence class | Status | Source |
|---|---|---|---|---|---|
| 1 | | | theoretical / demonstrated / implementation / quantum / experimental | PASS/FAIL/WARNING/NOT TESTED/NOT APPLICABLE/BLOCKED | |

## Access policy and network exposure

(PASS/FAIL/WARNING/NOT TESTED per item: password auth, root login, AuthenticationMethods, forwarding, rate limiting, firewall, reachability, alternative access paths.)

## Integration compatibility

(Attach `compatibility-matrix.md`.)

## Agreed plan, actions taken, approvals

| Stage | Approval scope (server, commands, plan version) | Done | Result |
|---|---|---|---|

## Test results

| Test ID | Status | Notes |
|---|---|---|

## State before / after

| Item | Before | After |
|---|---|---|

## Remaining risks and compensating controls

## Not checked / blocked (and why)

## Next steps

## Rollback instructions

(Reference `rollback-plan.md`; no secrets.)
