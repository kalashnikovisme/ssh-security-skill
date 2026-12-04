# Connector catalog (who and what connects to the server)

Use as a checklist during soft migration step 5-7. For every connector: **what to inspect safely, what must change, who does it, how to verify.** Never read key contents, tokens or secret values; names and metadata only. Everything involving a key, passphrase, token or `known_hosts` value is a user-only action. State changes need approval.

## Method for every connector
1. Identify the SSH client/library it uses and its version (can it negotiate the new KEX?).
2. What it stores about the server: host/port, host-key pin, credentials. Change **port/host alias** (non-secret) and the **host-key pin** (user-only) for the new endpoint. If a new user key is needed, the user generates and registers it.
3. Update on the new endpoint, test, record `connector:<name>`.

## Catalog

| Connector | Inspect safely | Typical change | Who |
|---|---|---|---|
| **GitHub Actions deploying to the server** | `gh workflow list`, workflow files in the repo, `gh variable list` (names/values of non-secret variables), `gh secret list` (names only) | Port variable/secret name, host-key pin secret, `ssh`/`scp`/`rsync` steps, runner OpenSSH support (`ssh -V`, `ssh -Q kex` in a test job) | Agent: workflow files and non-secret variables (`gh variable set`) after approval. User: secret values (`gh secret set` with a value) |
| **Hosting web console** (DigitalOcean Droplet Console, and the equivalents at other providers: browser console/SSH, "connect" button) | Ask the user: provider, whether the browser console is used or planned, and which option they use. Do not read `authorized_keys` or the agent's files. See the section below | Console connects over SSH itself with a provider-managed key, so the sshd it reaches must accept that key type, user, port and auth method | User (tests in the panel); agent: non-secret sshd settings after approval |
| **GitHub deploy keys** (the server pulling a repo) | `gh repo deploy-key list --json id,title,readOnly,createdAt` (**never request the `key` field**) | Usually unchanged; changes only if a new key type is adopted (user generates; user adds) | User |
| **GitLab CI/CD** | `.gitlab-ci.yml`, `glab ci` status; variable **names** only (do not list values: `glab variable list` prints values) | `SSH_PORT` style variables, known-hosts variable, runner image's OpenSSH | Agent: pipeline files. User: variable values, keys |
| **Kamal** | `config/deploy*.yml` structure, `gem list net-ssh`, `netssh_capabilities.py` | `ssh:` block (port), Net::SSH upgrade if needed | `integrations/kamal.md` |
| **Capistrano / SSHKit / Net::SSH tools** | `Capfile`, `config/deploy*.rb`, Gemfile.lock | `ssh_options` port, library upgrade | `integrations/capistrano.md`, `net-ssh.md` |
| **Ansible** | `ansible.cfg` (structure), inventory aliases, `ssh_args` | `ansible_port`, ControlPersist re-test, connection plugin version | `integrations/ansible.md` |
| **Terraform / provisioners** | `*.tf` connection blocks (no secrets) | `port`, `host_key` pins | user for pins |
| **Jenkins / other CI** | job definitions' SSH steps (not credentials) | port, known-hosts, agent image's OpenSSH | agent: job config; user: credentials |
| **Other servers** (server-to-server: rsync, scp, DB replication, Git remotes, bastion/ProxyJump) | `~/.ssh/config`-style *host entries are inside ~/.ssh and not read*: ask the user which servers and how | port/alias, host-key pin on each peer | user (on each peer) with agent instructions |
| **Backups** (restic, Borg, rsync) | job definitions, timers (`systemctl list-timers` read-only), tool versions | repository URL port, restore test on synthetic data | `integrations/backups.md` |
| **Monitoring / health checks** | check definitions | port/alias, algorithm support of the checker | agent+user |
| **Cron / systemd timers on other machines** | unit and cron entries (not secrets) | port/alias | user |
| **Databases/admin tools over SSH tunnels** | tool connection profiles (ask the user; do not read stored passwords) | tunnel port, algorithms | user |
| **IDE remote development** | IDE's SSH config entries (ask) | host/port, client's OpenSSH version | user |
| **Webhooks / deploy hooks using SSH** | service settings | port | user/service UI |
| **AI agents and other automation** | their config structure | port, key | user |
| **People** | which accounts exist (names as aliases) | new client config, new key if needed | user, with the generated client config |

## Hosting web console (ask together with GitHub Actions and the other connectors)

Always ask this **in the same inventory step as GitHub Actions and the other connectors**, as a separate item, because a hardening that is fine for people and CI can silently lock the provider's browser console out. It is also part of the fallback access (`references/fallback-access-and-backup.md`): if the console stops working, the fallback is gone.

Ask, one question at a time, in plain language: "Do you (or might you) use your hosting's web console to log in to this server?" If yes, collect (non-secret only): provider and console name; which user it logs in as (usually root, or a chosen user); whether it works today (the user opens it and tells you); and whether the provider's agent is installed on the server (name only, `systemctl status <agent>` read-only).

How to open it, tell the user to do it themselves (never ask for panel credentials):
- **DigitalOcean**: in the control panel open the Droplet, go to **Access**, then **Launch Droplet Console** (the browser console; the older recovery console is under **Access > Recovery Console**). Verify the exact current wording against DigitalOcean's docs.
- Other providers: look up the current official docs for the equivalent (serial console, VNC/KVM, browser SSH) and give the steps.

What to find out and respect: the owner reports that as of December 2026 DigitalOcean's web console uses a provider-managed key of type `ecdsa-sha2-nistp256`. Treat this as a fact **to confirm** from current DigitalOcean documentation, not from memory. Consequences for the plan:
- The sshd instance the console reaches (normally the system sshd on the default port, as the console's configured user) must keep accepting that key type and public-key authentication, and must keep `PermitRootLogin` and `AllowUsers`/`Match` rules compatible with the console's user. Do not restrict `PubkeyAcceptedAlgorithms` or `HostKeyAlgorithms` in a way that excludes `ecdsa-sha2-nistp256` on that instance, and do not move that instance off the port the console expects, until the user has tested the console against the new setup.
- This conflicts with the quantum-strict policy (ECDSA is classical). Record it as a **provider-imposed dependency**: report it as BROKEN (owner policy), name the compensating controls (console path is short-lived and provider-controlled, firewall/VPN limits on exposure, the algorithm is allowed only for that user via a `Match` block where the provider's mechanism allows it), set a re-check date, and ask the provider about post-quantum support. It is never "leave as is, it is safe".
- In the soft migration the old sshd keeps serving the console until the user confirms the console works with the new instance (or the provider documents another way). Record `connector:hosting-web-console`: PASS only after the user opens the console and confirms a working login after the change.
- Never read the key the provider placed on the server; the user compares nothing in chat.

Unknown connector: ask what it is, treat as unknown, find its SSH client/library and test it like the rest.

## Verification evidence
User confirmation for each, plus corroboration from `journalctl -u <new unit> --no-pager | python3 scripts/connections_summary.py` (anonymous). Do not mark PASS on a dry run.

**3.1.0:** for DigitalOcean the full console scenario (separate console sshd, droplet-agent drop-in, JIT firewall, Recovery Console checks, exception handling) is in `integrations/digitalocean.md`; load it instead of the generic rules above whenever DigitalOcean or `droplet-agent` is present.
