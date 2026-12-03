# Other platforms

Treat anything not listed as **unknown**: gather facts with read-only version commands, find the vendor's security channel, and say what you could not verify. Do not extrapolate from Linux behavior.

- **Alpine / musl**: `apk info openssh`; minimal images often lack Python and `systemctl`: use plain commands from `references/audit.md`. Note: musl-specific edge cases have appeared in upstream release notes; check them.
- **OpenBSD**: OpenSSH is part of the base system; updates via `syspatch`/release upgrades; upstream docs apply most directly.
- **FreeBSD**: base-system OpenSSH or `security/openssh-portable` port; check `freebsd-version`, `pkg info`. Service `sshd` via `service`.
- **macOS**: Apple ships its own OpenSSH build with its own version lag and OS-managed updates; client behavior (Keychain/agent integration) differs. Server (Remote Login) is a system setting.
- **Windows**: Microsoft's OpenSSH (`Get-WindowsCapability -Online -Name OpenSSH*`, `ssh -V`); config at `%ProgramData%\ssh\sshd_config`; permissions are ACL-based. The Python helper scripts run on Windows too but POSIX-only checks (`stat`, `systemctl`) will report as unavailable: mark those NOT TESTED.
- **Containers / appliances / network devices**: the OpenSSH you audit may belong to the image, a sidecar or the vendor firmware; ask who updates it.
- **Cloud images**: provider agents may manage `authorized_keys`/config (cloud-init); changes can be overwritten at boot: check how config is managed before editing.
