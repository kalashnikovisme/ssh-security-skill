# Compatibility matrix: <server-alias>

Confirmed by the user: yes / no (the map is incomplete until yes). Date: YYYY-MM-DD

| Integration | Version | SSH client / library | Connection method (no secrets) | Supported algorithms (evidence) | Potential problems | Safe test method | Result | Required change |
|---|---|---|---|---|---|---|---|---|
| Kamal | | SSHKit + Net::SSH <version> | `ssh:` block in deploy config, user's agent | `netssh_capabilities.py` output | no PQ KEX; rate limits | `negotiated.py`-style test, staging `kamal details` | NOT TESTED | |
| CI deploy job | | runner OpenSSH <version> | pinned host key, deploy user | `ssh -Q kex` in test job | | test workflow on throwaway target | NOT TESTED | |
| Backup job | | OpenSSH <version> | SFTP, restricted account | | | restore of synthetic data | NOT TESTED | |
| Human admin | | OpenSSH <version> | key / FIDO2 | `ssh -Q` | | negotiated.py | NOT TESTED | |

Result values: PASS, FAIL, WARNING, NOT TESTED, NOT APPLICABLE, BLOCKED.
