# Audit checklist (read-only)

Show a command card before each command (SKILL.md 0.3). Every command here is read-only, but classify with `python3 scripts/safety_gate.py check '<cmd>'` when in doubt. Anything not on the allowlist needs approval.

Statuses: PASS, FAIL, WARNING, NOT TESTED, NOT APPLICABLE, BLOCKED. Untested = NOT TESTED, never PASS.

Fast path: `python3 scripts/probe.py plan client|server` shows the commands, then `probe.py client` (local) or `sudo python3 scripts/probe.py server` (on the server, run by the user or by you via approved SSH). Manual equivalents below.

## A. Software (client and server, separately)

| Check | Command | Notes |
|---|---|---|
| OS, support status | `cat /etc/os-release` | Compare to the vendor's support calendar (official source). |
| OpenSSH version | `ssh -V` | Both the client machine and the server. |
| Package version and origin | `dpkg-query -W openssh-server` / `rpm -q openssh-server` / `pacman -Q openssh` / `apt-cache policy openssh-server` | Origin: distro archive vs. third-party repo vs. source build. |
| Crypto libraries | `dpkg-query -W libssl3` / `openssl` equivalents | Linked library matters for FIPS/PQ. |
| Patch status | `python3 scripts/advisory.py verdict ...` after reading the distro tracker | Backports: old upstream number is not a verdict. |
| Future updates | OS support window; is the repo still receiving security updates? | |

## B. Cryptography

| Check | Command | Interpretation |
|---|---|---|
| Algorithms this client supports | `ssh -Q kex`, `ssh -Q key`, `ssh -Q sig`, `ssh -Q cipher`, `ssh -Q mac` | Supported by the client only. |
| Server effective config | `sudo sshd -T \| python3 scripts/output_filter.py` | Includes `Include` and `Match` defaults. For a given connection also `sshd -T -C user=...,host=...,addr=...` (ask the user for synthetic values; do not put real addresses in reports). |
| Config validity | `sudo sshd -t` | Exit status only. |
| **Negotiated** algorithms | `python3 scripts/negotiated.py --dest <alias> [--ssh-config FILE]` | Supported != used. Compare to the server list and to the library's own table. |
| Fallback | `python3 scripts/compat.py check --server-kex ... --client name=... [--require-pq]` | Any remaining classical KEX = downgrade-capable path. |
| Maturity labels | `python3 scripts/compat.py classify <names>` | experimental/unknown are never "stable". For the quantum-strict decision use `python3 scripts/policy_engine.py` and `references/quantum-strict.md`. |

Apply the owner policy (SKILL.md 0.6a): `python3 scripts/compat.py policy --kex <server kex list> --hostkeys <types> --userkeys <types>`; classical X25519/Ed25519/RSA/ECDSA are never reported as "protected".

Assess separately: user authentication (key types, FIDO2, certificates), host authentication (host key types offered, RSA size, SHA-1 `ssh-rsa`), KEX (classical vs. hybrid PQ), ciphers, MACs. See `references/cryptography.md`, `references/post-quantum.md`.

## C. Access policy (from the filtered effective config)

PasswordAuthentication, PubkeyAuthentication, KbdInteractiveAuthentication, PermitRootLogin, PermitEmptyPasswords, AuthenticationMethods, UsePAM, AllowUsers/AllowGroups (counts only), AllowAgentForwarding, AllowTcpForwarding, X11Forwarding, PermitTunnel, GatewayPorts, ClientAliveInterval/CountMax, MaxAuthTries, MaxStartups, LoginGraceTime, PerSourcePenalties/rate limiting, StrictModes. Also: MFA/TOTP via PAM, FIDO2 `sk-` keys, SSH certificates (TrustedUserCAKeys present?), separate automation accounts.

Permissions without reading content: `stat -c '%a %U %G' /etc/ssh/sshd_config`, `stat -c '%a %U %G' /etc/ssh/sshd_config.d`.

Do not change parameters mechanically: forwarding, agent forwarding, PAM and password auth may be needed by deploys, bastions or tunnels. Ask what depends on them.

## D. Network exposure

Firewall state read-only: `sudo ufw status`, `sudo nft list ruleset` (can be long; summarize), `sudo iptables -S`, `sudo firewall-cmd --list-all`. Cloud firewalls/security groups: the user checks the provider console themselves and tells you only open/closed per port and source class. Is SSH reachable from the internet? Allowlist possible? Bastion/VPN/WireGuard/Tailscale? Brute-force protection (fail2ban/alternatives, `PerSourcePenalties`)? A non-default port is not a cryptographic control; do not count it as one.

## E. Alternative access paths

Other ways in that bypass the SSH policy: second sshd instance/port, provider agent/console, web shell, VPN-only SSH, serial console, old service accounts, shared deploy users, CI runners with SSH access, `authorized_keys` command options (existence only, you do not read the file). Ask the user; list as findings with NOT TESTED if you cannot verify.

## F. Output

Fill `templates/audit-report.md`. List what was NOT checked. Rank: Critical, High, Medium, Low, Future, Unknown.
