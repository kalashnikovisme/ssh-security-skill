# Fedora

- Short support windows: check end-of-life dates (official Fedora schedule). EOL = no security updates.
- Packages `openssh-server`, `openssh-clients`; `rpm -q`, `dnf info`/`dnf updateinfo` (read-only queries). Security advisories via Bodhi/Fedora security pages.
- **System-wide crypto policy** (`update-crypto-policies --show`, `/etc/crypto-policies/`) drives the default KEX/cipher/MAC/host-key lists for OpenSSH. A change to sshd_config algorithm lists may be overridden or restricted by policy; changing policy affects all crypto consumers: approval and testing required, and a separate SSH-only override is preferable to relaxing the whole policy.
- Config drop-ins `/etc/ssh/sshd_config.d/*.conf` (included at top, first match wins). SELinux: file contexts and port labels matter for a parallel sshd on a new port (`semanage port` is a state change).
- Firewall: `firewalld` (`firewall-cmd --list-all`).
