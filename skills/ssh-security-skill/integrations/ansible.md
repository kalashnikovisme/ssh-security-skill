# Ansible

Control node uses the system `ssh` (default `ssh` connection plugin, `ansible_ssh_*` and `ssh_args`) or Paramiko if configured. Check which: `ansible --version` (shows config), `ansible-config dump --only-changed` (may reveal paths; review before sharing; no vault contents).

- Different clients mean different algorithm support: OpenSSH on the control node vs. Paramiko (its own tables).
- `ssh_args` often contain `-o StrictHostKeyChecking=no` or `ControlMaster`/`ControlPersist`: flag the first as a finding; ControlPersist hides policy changes until the master socket dies, so test with `-o ControlPath=none`.
- Dependencies: `become` over SSH, `ansible_user` accounts, bastions via `ProxyJump`.
- Safe tests: `ansible all -m ping --limit <test host>` (connects, runs a module: needs approval), `ansible-playbook --check --diff` against staging. Never put vault passwords on the command line.
