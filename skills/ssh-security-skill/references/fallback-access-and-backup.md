# Fallback access and backup (mandatory before any change of the main SSH)

Two things are required before the first change to the main SSH service: **(A) an independent fallback access path** and **(B) a backup offer**. Neither requires credentials: the user checks the provider panel themselves, you never receive cloud credentials.

## A. Fallback access: ask, then research

1. **Always ask**, in plain language, one question: "Do you have a second way into the server that does not depend on SSH, such as the provider's web console or a rescue/recovery mode?" Do not skip it, do not assume the answer, do not ask it as part of a menu. Without a confirmed fallback, do not change the main SSH service (SKILL.md 0.5); read-only audit may continue.
2. **If the answer is yes**: ask the user to open it themselves and confirm they can reach a login prompt (console) or know how to boot rescue mode. Record it with `state_store.py` as the fallback gate. Never ask for the panel login, tokens or passwords.
3. **If the answer is no or "not sure"**: do a short research **for this specific project** and propose concrete ways to get one. Use only non-identifying facts (provider name, OS, stack) and generic search terms; never send hostnames, IPs or account details to search engines (SKILL.md 0.2).
   - Find out, from the repository and the user's words, where the server lives: read-only look at project files that are not secrets (`config/deploy*.yml` hosts replaced by aliases, Terraform provider blocks, README/docs, Dockerfile). Do not open `.env`, credentials, or state files with secrets.
   - Per provider, look up current official documentation for: web/VNC/serial console, rescue/recovery mode, snapshot + restore, out-of-band user/key injection, "reset root access". Examples of what exists (verify against the current docs, do not trust memory): DigitalOcean Recovery Console / Droplet Console, Hetzner Rescue System and Console, AWS EC2 Instance Connect / Session Manager / EBS detach-and-mount, GCP serial console, Azure serial console, bare metal IPMI/iDRAC/iLO/KVM.
   - Also consider: a second admin user with a separate key on a **separate** parallel sshd (tested port), a bastion/VPN path, a provider snapshot taken right before the change, Tailscale/WireGuard as a second network path (user-only setup).
   - Present 1-3 options for this project, each explained plainly (what it is, what it costs, how long it takes, what could go wrong), with a recommendation. Then guide the user step by step to set it up and to **test it themselves** before you continue.
4. **Ask how the hosting web console connects** (provider, which user, key type; for DigitalOcean the Droplet Console, opened in the panel under Access) so hardening does not break it. Details and rules: "Hosting web console" in `integrations/connectors.md`; ask it together with the GitHub Actions and other connector questions.
5. Re-check at the start of each later stage: the fallback must still be confirmed for that server (pseudonym).

## B. Backup: always offer, route to the matching skill

Before the first change, offer the user a backup of what the change can break or what is lost if the server cannot be recovered: provider snapshot, a copy of SSH config (use `rollback_guard.py`, which does not print contents), and application data/database. Offer it; if the user declines, record that and continue only with read-only work or changes that cannot affect data.

Choose the backup route by project type (detect from non-secret project files):

- **Ruby on Rails app** (Gemfile with `rails`, `config/application.rb`): use the **`tramway-skill`** skill (https://github.com/purple-magic/tramway-skill), which covers database dump/restore and deployment for Rails projects.
- **Any other stack deployed with Kamal or Docker**: use the **`kamal-deploy-skill`** skill (https://github.com/kalashnikovisme/kamal-deploy-skill) for deployment/backup setup (it redirects Rails projects to tramway-skill).
- If the skill is not installed, tell the user its repository URL and how to install it; do not download-and-execute anything (SKILL.md 0.3). If neither fits, use `integrations/backups.md` and the provider snapshot.

Invoke the other skill through the Skill tool in Claude Code (or ask the user to run it in Codex), pass it only the stack/provider facts, and never pass secrets. A backup is only counted when a **restore was tested** on synthetic or throwaway data, or the user confirms the snapshot exists in their panel.

On DigitalOcean the Web Console does **not** count as independent fallback: only the Recovery Console does, and only after the user logs in to the OS through it (`integrations/digitalocean.md`).
