# Debian

- Support status: stable / oldstable / LTS windows from the official Debian pages.
- Packages `openssh-server`/`openssh-client`; `dpkg-query -W`, `apt-cache policy`. Debian security tracker: https://security-tracker.debian.org/ per source package (`openssh`), per suite.
- **Backports:** security fixes keep the upstream number; compare the package version to the tracker's "fixed in" version with `advisory.py` (dpkg ordering incl. epoch, `~`).
- `bookworm-backports`-style repos can supply newer OpenSSH; they are official but not security-supported the same way: record the trade-off and the update channel.
- Config: `Include /etc/ssh/sshd_config.d/*.conf` at top, first-match wins. Service `ssh`. `ssh.socket` may exist; check.
- Firewall varies (nftables default on recent releases; `ufw` optional).
