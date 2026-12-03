# Ubuntu

- Support status: check the release's standard/ESM window on the official Ubuntu lifecycle page; an out-of-support release gets no security fixes (Critical finding unless ESM is active).
- Packages: `openssh-server`, `openssh-client`. Version/origin: `dpkg-query -W openssh-server`, `apt-cache policy openssh-server` (shows archive pocket: `-security`, `-updates`, or a third-party PPA = finding to review).
- **Backports:** Ubuntu keeps the upstream version number for a release and patches it. Use the Ubuntu CVE tracker (https://ubuntu.com/security) per package/release and `scripts/advisory.py` with the fixed package version. An "old" `9.6p1` may be fully patched.
- Config: `/etc/ssh/sshd_config` with `Include /etc/ssh/sshd_config.d/*.conf` at the top; **first value wins**, so a drop-in sorted earlier overrides later ones and the main file. Verify with `sshd -T`.
- Newer releases may use socket activation (`ssh.socket`): port/listen changes can live in the socket unit rather than `sshd_config`; reload steps differ (`systemctl daemon-reload` then restart the socket). Verify with `systemctl is-active ssh.socket` and the release notes.
- Service name: `ssh` (alias `sshd`). Firewall: `ufw` commonly; check status read-only.
- Upgrades: `apt` changes are state changes (approval). Prefer `-security`/`-updates` pockets; no unverified PPAs. Consider `unattended-upgrades` status for ongoing security fixes (read-only check of whether it is enabled).
