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

## quantum-strict matrix (mandatory; generate with `python3 scripts/policy_engine.py evaluate-store --store .ssh-security --server <alias>`; label user attestations as "user-confirmed")

Statuses: PASS, FAIL, UNKNOWN, BLOCKED, APPROVED_EXCEPTION, PARTIAL, NOT_APPLICABLE (with justification). No evidence means UNKNOWN, never PASS.

| Check | Actual result | Evidence | Status |
|---|---|---|---|
| PQ Key Exchange | | | |
| PQ Host Authentication | | | |
| PQ User Authentication | | | |
| PQ CA Signatures | | | |
| Symmetric Encryption | | | |
| Integrity Protection | | | |
| Classical Fallback Disabled | | | |
| Downgrade Protection | | | |
| Network Bypass Protection | | | |
| Effective Configuration | | | |
| Software Security | | | |
| Deployment Transport | | | |
| Backup Transport | | | |
| Recovery Access | | | |
| Approved Exceptions | | | |

Security status: (PASS / FAIL / UNKNOWN / BLOCKED / APPROVED_EXCEPTION / PARTIAL)
Operational status: (ALLOWED / ALLOWED_BY_OWNER_EXCEPTION / BLOCKED_FOR_NEW_OPERATIONS)
Enforcement level: (ADVISORY / HOOK_ENFORCED / ISOLATED_ENFORCEMENT: copy the output of `scripts/enforcement_status.py`; this is a separate axis from the security status)

For every violation: severity, cause, affected components, consequence under the threat model, possible solutions, recommended solution, required user action.

## What can an adversary do if classical asymmetric cryptography is fully compromised?

Cover: decrypting recorded traffic (KEX); impersonating servers (host authentication); impersonating users (user authentication); forging certificates (CA signatures); active man-in-the-middle and downgrade; bypass paths (extra sshd, IPv6, CI, backups, provider console). Do not limit this to traffic decryption.

## Findings

| # | Severity (Critical/High/Medium/Low/Future/Unknown) | Finding | Evidence class | Status | Source |
|---|---|---|---|---|---|
| 1 | | | theoretical / demonstrated / implementation / quantum / experimental-or-draft | PASS/FAIL/WARNING/NOT TESTED/NOT APPLICABLE/BLOCKED | |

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

## DigitalOcean Console (if applicable; `scripts/do_console.py report`)

Main PQ SSH: | Droplet Console SSH state: | Recovery Console (user-verified with OS login): | Cloud Firewall: | Host firewall: | Exceptions: | JIT state / remaining: | Active classical sessions: | Web Console check (user): | Control-plane cryptography: UNVERIFIED unless evidenced. A legacy console is never an infrastructure PASS.
