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

Unknown connector: ask what it is, treat as unknown, find its SSH client/library and test it like the rest.

## Verification evidence
User confirmation for each, plus corroboration from `journalctl -u <new unit> --no-pager | python3 scripts/connections_summary.py` (anonymous). Do not mark PASS on a dry run.
