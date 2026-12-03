# Capistrano

Built on SSHKit and Net::SSH (see `sshkit.md`, `net-ssh.md`). Read `Capfile`, `config/deploy.rb`, `config/deploy/*.rb` for structure (`server`, `ssh_options`, `forward_agent`, `keys`). Do not read key files or secrets.

- `forward_agent: true` relies on `AllowAgentForwarding` on the server; hardening it will break such deploys. Prefer deploy keys scoped per repository and a dedicated deploy user; agent forwarding exposes the agent to the remote host's root.
- Git over SSH on the server (fetching the repo) is a **second** SSH client and key; include it in the matrix.
- Safe tests: `bundle exec cap <stage> doctor` and `cap <stage> deploy:check` against staging (approval required; they connect). Not proof of a real deploy.
