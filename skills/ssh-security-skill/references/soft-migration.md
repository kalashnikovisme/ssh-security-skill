# Soft migration (the default path to a newer OpenSSH)

When the installed OpenSSH cannot offer what the policy needs (for example no ML-KEM hybrid key exchange), the **first and recommended option is always this soft migration**. It is never optional to offer, and "stay on the current setup" is **never** offered as an option. A temporary state during migration is described as temporary, with a next step and a date.

Soft migration = bring a newer OpenSSH server up **next to** the old one on a free port, prove it works, move every connector (user and service) to it one by one, and only then replace the old one. The old sshd keeps running as the fallback the whole time.

Lead the user through it step by step (SKILL.md section 2). Explain each step in plain language first (`references/explain-for-non-experts.md`). Every state change needs its own approval (SKILL.md 0.4); show a command card for every command.

## Steps

### 1. Prepare (read-only + plan)
Audit and research as usual. Choose the OpenSSH source with provenance in mind (`references/migration.md`): official signed package from the OS vendor if one is available (a newer OS release, vendor backports), otherwise the upstream signed release built from source in a **separate prefix** (`/opt/openssh-new`, never over the system package, never replacing system crypto libraries). Verify signature and checksum; the user verifies the signing key through an independent channel. Run the upstream tests when building. Check fallback access (console/rescue) and a tested rollback (`references/rollback.md`).

### 2. Deploy the new sshd on a free port (approval)
- Find a free port read-only (`ss -ltn`). Example only: 2222. Never assume.
- Separate config file, separate host keys (generated on the server for this instance; approval), separate `AuthorizedKeysFile` and `PidFile`, separate systemd unit with a distinct name (for example `ssh-new.service`), `AllowUsers` limited to the test account at first, no root login, no forwarding unless needed.
- Policy for the new instance: PQ hybrid KEX first, ML-KEM preferred; classical entries only as long as a connector still needs them (tracked, with a removal date).
- Validate with the NEW binary: `/opt/openssh-new/sbin/sshd -t -f <config>`.
- Open the firewall for the new port **only for the user's address** (user also checks the cloud firewall). Do not touch port 22.
- No autostart until the tests pass; then enable the unit (approval).

### 3. Test availability
`python3 scripts/negotiated.py --dest <new alias> --ssh-config <generated config>` shows the negotiated KEX (must be the PQ hybrid), host key type, auth method. Negative tests: forbidden algorithm rejected, password rejected, unsupported client fails cleanly. Port 22 must be unchanged.

### 4. Set up this computer for the connection
Generate (outside `~/.ssh`, so the agent never touches your personal key directory) a ready-to-use SSH client config for the new endpoint, with a host alias, port, user, `KexAlgorithms` as per policy, `StrictHostKeyChecking yes`, `IdentitiesOnly yes` and a **placeholder** for the identity file, in `.ssh-security/ssh_config_<alias>` (git-ignored). Explain `ssh -F .ssh-security/ssh_config_<alias> <alias>` and how the user can `Include` it from their own config (user-only edit). If this computer's OpenSSH client does not support the required KEX, say so and offer the soft path for the client too (newer client package or user-prefix build, approval). New user keys: **user-only** (`references/user-key-operations.md`); the agent sees only the allowlisted `negotiated.py` result. Host key trust for the new instance: the user compares the new host key fingerprint out of band, themselves.

### 5. Ask who and what connects (one question at a time, with examples)
After the new endpoint works, ask in plain language:
1. **Which people/accounts** log into this server (names as aliases, no keys)?
2. **Which services** connect to it? Offer the catalog in `integrations/connectors.md` as a checklist the user can tick: other servers, the hosting provider's web console (how it connects and which key type it uses: `integrations/connectors.md`), GitHub (deploy via Actions or deploy keys), GitLab (CI/CD), Kamal, Capistrano, Ansible, Terraform, Jenkins, other CI, backups (restic/Borg/rsync), monitoring, cron/systemd timers, database admin tools, IDE remote development, bastion/ProxyJump, tunnels, webhooks, AI agents/automation, anything else.
Record each as `state_store.py record <server> connector:<name> NOT TESTED` and have the user **confirm the list is complete** (`confirm ... connectors_inventory_confirmed_by_user`). The list is incomplete until they say so.

### 6. Update each connector
For each connector follow `integrations/connectors.md`: study what is available in the code or the service with **safe, non-secret** commands (for example `gh` for GitHub: variable and secret *names*, workflow files; never secret values, never key contents), then either give the user exact step-by-step instructions or do the non-secret changes yourself after approval (port, host alias, variable values that are not secrets, workflow files, `deploy.yml` `ssh:` settings). Anything with a key, passphrase, token or `known_hosts` value is **user-only**. The connector's real SSH library must be able to negotiate the new policy (`netssh_capabilities.py` for Ruby tools); if it cannot, record WARNING, the library must be updated first, and the connector stays on the old endpoint **with** the compensating controls from SKILL.md section 6, and the soft migration is reported as partial.

### 7. Verify every connector with the new crypto
Ask the user to run/trigger each connector against the new endpoint and confirm the result. Corroborate without secrets: `journalctl -u ssh-new --no-pager | python3 scripts/connections_summary.py` (anonymous counts by method, pseudonymized users, distinct sources, algorithm mismatches). Record `connector:<name>` PASS only after the user confirms it connected using the new endpoint (and, where measurable, the new key exchange).

### 8. Replace the old OpenSSH (approval, only now)
Check `python3 scripts/state_store.py --state .ssh-security/state.json can-replace-old <server>`; it must say OK (new service verified, negative tests, every connector PASS, fallback access, tested rollback, connectors inventory confirmed). Then, with approval of the exact commands and `rollback_guard.py` where useful: move the new sshd to port 22 or switch the system service to the new build, update firewall, keep the old binary and config for rollback, keep a session open, verify from a new session, repeat the connector checks, then remove the temporary extra port and the old classical-only configuration. Subtractive changes (removing classical KEX) are a separate approved step.

### 9. Report
`templates/audit-report.md` with before/after, remaining classical items, compensating controls, re-check date.

## Never
Offer "stay as is" as an option; touch port 22 before step 8; replace the old OpenSSH while any connector is unconfirmed; read key contents or secret values to "help" a connector; claim full protection while a connector still uses the old endpoint.
