# Dependency map and compatibility matrix

Never assume the system `ssh` is what your automation uses. Many tools bundle their own SSH implementation: upgrading system OpenSSH does **not** upgrade their algorithm support.

## Discover (safe metadata only)

Ask the user and use permitted project files; do not scan CI secrets, `.env`, private configs, or home directories.

- Project files that are safe to read: `Gemfile`/`Gemfile.lock` (gem names and versions), `config/deploy*.yml` (but not `.kamal/secrets*`), `Capfile`, `inventory` *structure* (ask for aliases only), workflow files under `.github/workflows` (never secret values), `Dockerfile`, `Makefile`.
- Ask: what connects to the server, from where, with what client/library, how (agent, key file, certificate, bastion), how often (cron/timers), and what breaks if SSH is down.
- Candidates: Kamal, Net::SSH, SSHKit, Capistrano, Ansible, Terraform provisioners, GitHub Actions, GitLab CI, Jenkins, Git over SSH, Docker over SSH, SCP/SFTP, rsync, Restic, Borg, monitoring, cron/systemd timers, bastions/ProxyJump, tunnels, IDE remote dev, other AI agents/automations.

The map is **incomplete until the user confirms it.** Mark each row's source (observed / user-stated / assumed).

## Matrix columns (`templates/compatibility-matrix.md`)

Integration | Version | SSH client or library | Connection method (no secrets) | Supported algorithms (evidence) | Potential problems | Safe test method | Result | Required change

Evidence for "supported algorithms": the tool's own table (e.g. `netssh_capabilities.py`), release notes, or a test connection via `negotiated.py`-style output. "Same OpenSSH as the system" is a claim to verify (`ssh -V` in that environment: CI image, container, runner).

## Reasoning rules

1. Per integration, compute the intersection with the proposed server policy per layer (KEX, host key, cipher, MAC, user auth) with `scripts/compat.py check`. Empty intersection = breaks.
2. Non-empty intersection that only contains classical algorithms = works but gets no PQ benefit and **keeps the fallback alive**.
3. A dry-run is not a deploy. Real production deploys need separate approval.
4. Old consumers you cannot upgrade yet: compensating controls (IP allowlist, dedicated deploy user with limited commands, separate endpoint/port, VPN or bastion, second factor for admins). Name them in the report.
5. Report which components are not ready, and who/what must change.

## Result values

PASS (tested ok) | FAIL | WARNING (works, degraded e.g. classical fallback) | NOT TESTED | NOT APPLICABLE (with reason) | BLOCKED (cannot test; say why).

## DigitalOcean Droplet Console

A provider browser console is a separate connector with its own client, port and keys: row `hosting-web-console` in the matrix, handled by `integrations/digitalocean.md`. Web Console working is not proof that the Recovery Console works, and neither is proof of post-quantum protection.
