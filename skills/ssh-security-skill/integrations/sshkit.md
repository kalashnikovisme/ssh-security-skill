# SSHKit

SSHKit uses Net::SSH by default (the `Netssh` backend); its SSH options are passed through to Net::SSH (`ssh_options`). See `net-ssh.md` for algorithm support. Used by Capistrano and Kamal.

- Check: `gem list sshkit`, `Gemfile.lock`; `ssh_options` in the deploy/inventory definition (structure only, no key data).
- Concurrency: SSHKit opens many sessions; verify `MaxSessions`/`MaxStartups`/rate limits.
- Pooling and connection reuse: a policy change can leave old pooled connections alive; test with fresh processes.
- Never change `verify_host_key`/`known_hosts_file` to bypass host-key problems.
