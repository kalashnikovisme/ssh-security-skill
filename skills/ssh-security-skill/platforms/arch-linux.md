# Arch Linux

- Rolling release: package `openssh` tracks upstream closely, with **no long-lived backport model**: the installed version number is meaningful for CVE assessment (still check https://security.archlinux.org/).
- `pacman -Q openssh`, `pacman -Qi openssh` (metadata). Partial upgrades are unsupported: upgrading only `openssh` can break linkage with libraries; use the full-system upgrade the user approves (`pacman -Syu` is a state change and may require a reboot/service restart).
- Service: `sshd` (`systemctl is-active sshd`); drop-ins in `/etc/ssh/sshd_config.d/*.conf` (check that the main file includes them; first-match wins).
- Because versions move fast, algorithm defaults change with upgrades: re-run Review after every major OpenSSH bump and check release notes for removed algorithms (DSA removal, DH defaults).
- AUR/self-built OpenSSH: provenance review required; prefer the repo package.
