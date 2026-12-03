# RHEL and derivatives (Rocky, Alma, CentOS Stream)

- Lifecycle: check the vendor's support/ELS dates. OpenSSH versions are old but **heavily backported**: judge by the Red Hat errata / CVE pages (https://access.redhat.com/security/) and `rpm -q --changelog openssh` metadata, not by the upstream number. Use `advisory.py` with the fixed NVR.
- `rpm -q openssh-server`, `dnf updateinfo list security` (read-only).
- **Crypto policies** (`update-crypto-policies --show`; DEFAULT/FUTURE/FIPS/...): control algorithm sets. FIPS mode restricts algorithms and may exclude newer ones (e.g. PQ hybrids may not be available/approved): never assume; check vendor documentation.
- SELinux enforcing: a second sshd needs correct context/port labels; test in permissive only on a test host and with approval.
- Service `sshd`; firewall `firewalld`.
- Newer OpenSSH may not be offered by the vendor; third-party builds lose vendor support: record this trade-off.
