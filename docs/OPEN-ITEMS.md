# Open items and honest limits (release 2.1.0)

Status vocabulary: DONE, NOT_RUN (not executed), BLOCKED (needs something the owner must provide), SKIPPED (environment lacks it).

## Not executed in this release

| Item | Status | Why / what is needed |
|---|---|---|
| Refreshed research matrix for libssh, Paramiko, Go x/crypto/ssh, SSHKit, Kamal, Capistrano, Ansible, Net::SSH, PuTTY, NSA/CISA/NCSC, NIST, IETF drafts | NOT_RUN | Needs web access to primary sources and per-tool practical tests; the existing statements in `references/` remain dated 2026-12-04 snapshots and must be re-verified. Do not read the absence of PQ support there as final. Practical results we DO have: Net::SSH 7.3.8 / SSHKit 1.25.1 / Kamal 2.12.0 work through a ProxyCommand to a PQ OpenSSH (tests/integration/test_kamal_chain.py); Net::SSH alone cannot connect to the PQ-only endpoint |
| Isolation of the inner sshd from untrusted CONTAINERS and other local users | NOT_RUN (partly) | Tested: no TCP listener at all, Unix socket mode 0600 owned by the user, IPv4/IPv6 loopback probes. Not tested: a second OS user and a Docker container (needs root/another account and an image). Binding to localhost is not claimed as isolation |
| Real GitHub Actions workflow on a throw-away repository | BLOCKED | Needs a temporary repository/runner owned by the user; no production keys may be used. `.github/workflows/integration.yml` runs the local integration tests only |
| Live behavioural evals with real Claude Code and Codex | NOT_RUN | Needs paid API/credentials and the owner's consent. Reproduction plan: `tests/evals/live/README.md`. The existing `tests/evals` grade recorded traces only |
| Codex hook/sandbox integration | NOT_RUN | No verified Codex PreToolUse equivalent was exercised. Use sandbox + approval policy and call `workflow_gate.py` explicitly |
| Same-user separation of the evidence store | LIMIT | Documented in `docs/ENFORCEMENT.md`; needs a dedicated OS account |
| Algorithm database sources | LIMIT | `source` fields are citations (RFC/OpenSSH notes) from the 2026-12-04 review, not machine-fetched in this release |

| Independent code review | LIMIT | Not performed by a separate reviewer: only self-review plus exhaustive input mutation, seeded fuzzing and code mutation testing (`tools/mutation_test.py`, 92.7%; survivors are mostly message text and defensive duplicates) |
| `rollback_guard.py` / `report_lint.py` inside the gate | NOT_RUN | The gate requires the user-confirmed `rollback_plan_prepared` and `independent_access_verified` gates; it does not yet execute `rollback_guard.py` itself, and `report_lint.py` still runs only when the agent calls it |
| `optional_pq_flag` | LIMIT | The collector can only see the ssh config; a wrapper script or environment variable outside it is not visible (the record says so) |

## Remaining bypass possibilities (not exhaustive)

- Anyone who can edit `settings.json` or the hook environment can switch the gate off; so can an agent with unrestricted shell access running outside the hook matcher.
- A same-user process can read `.ssh-security/.key` and forge ledger entries, or drive `consent.py` through its own pty.
- A user who pastes the consent code into the chat hands it to the agent.
- Collectors trust the local `ssh`, `sshd`, `ss`, `/proc` binaries and the OpenSSH debug format (verified on OpenSSH 10.6p1; older clients without the `signing using` line yield UNKNOWN, not PASS).
- Firewalls, cloud security groups, VPN and console paths are invisible to the host; they only enter as user attestations, reported as such.
- `version_ok` proves only "upstream version >= policy.min_openssh"; distro backports and CVE status need `advisory.py`.
