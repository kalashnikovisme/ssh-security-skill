# ISOLATED_ENFORCEMENT: an enforcement boundary the agent does not control (opt-in)

Nothing here is installed by the skill. `enforcer/install.sh` prints a plan by default; `apply` needs root and your explicit decision.

## Why it exists

With the agent and the ledgers under the SAME OS user, every in-process protection (HMAC chain, `/dev/tty` code, hook) can be defeated by a process the agent starts: it can read `.ssh-security/.key`, edit the skill's code, or allocate its own pty. 3.0.0 therefore adds a mode where the decision is made by a **different OS user** that the agent cannot read, write or signal.

## Roles

| Role | Where | Can do | Cannot do |
|---|---|---|---|
| Agent (proposer) | your agent's OS user | `status`, `plan_set`, `collect`, `propose`, `gate`, `execute` on `agent/enforcer.sock` | read the store, key or TOTP secret; reach the approve socket; edit enforcer code/policy; grant anything |
| Collector | inside the daemon (user `sshsec-enforcer`) | run the evidence collectors on THIS machine, only on paths under `allowed_dirs`; rollback rehearsal uses a FIXED validate command (`true` or `sshd -t -f`), never a caller-supplied one; ssh configs containing `Match exec`/`ProxyCommand`/`Include` are refused (`ssh -G` would execute them) | collect for another machine (node binding) |
| Policy engine | inside the daemon | `workflow_gate.check` on the daemon's own evidence | be called with agent-supplied evidence |
| Consent | `approve/enforcer.sock` | accept a human's approval: 6-digit authenticator code (TOTP, RFC 6238, single use, 5 wrong codes = 5 min lockout); the approved content is the stored request, not text from the caller | be reached by the agent uid (directory group + SO_PEERCRED allowlist) |
| Executor | inside the daemon | run an already-proposed, already-approved TYPED operation (`operations.py`), re-checking the gate immediately before, no shell, 120 s limit | run an arbitrary command; run an operation whose effects are unknown |

There is no "run this command" endpoint. Requests are JSON lines on Unix sockets; the caller identity is the kernel's `SO_PEERCRED`.

## Layout (what `install.sh apply` creates)

```
/opt/ssh-security-enforcer/        root:root 0755   enforcerd.py client.py approve.py scripts/ data/ VERSION  (read-only for everyone else)
/etc/ssh-security/enforcer.json    root:root 0644   store path, agent_uids, human_uids, allowed_dirs   (the policy; the agent cannot edit it)
/var/lib/ssh-security/             sshsec-enforcer 0700  store/ (ledgers, .key) anchors/ totp.secret
/run/ssh-security/agent/           sshsec-enforcer:sshsec-agent 0710   enforcer.sock
/run/ssh-security/approve/         sshsec-enforcer:sshsec-human 0710   enforcer.sock
/etc/systemd/system/ssh-security-enforcer.service   NoNewPrivileges, ProtectSystem=strict, empty capability set, AF_UNIX/INET only
```

Anchors (the counter that detects a restored old copy of the ledgers) live under the enforcer's own directory, so a rollback needs the enforcer's account, not yours.

## Enable (you do this; the skill never does)

```bash
bash enforcer/install.sh plan  --allowed-dir /srv/ssh-work                     # read it
sudo bash enforcer/install.sh apply --allowed-dir /srv/ssh-work --agent-uid <agent uid> --human-uid <your uid>
# add the agent's OS user to group sshsec-agent, yourself to sshsec-human; scan the otpauth:// URI printed once into an authenticator app
python3 /opt/ssh-security-enforcer/client.py --socket /run/ssh-security/agent/enforcer.sock status      # mode: ISOLATED_ENFORCEMENT
```

For the boundary to mean anything the agent must run as **another OS user than you** (the human uid must not be the agent's uid: the TOTP secret on your phone is what a same-uid agent lacks, but a shell of yours that the agent drives still defeats the human step). Privileged operations (package update, `systemctl reload sshd`) need OS rights the enforcer user does not have: give it exactly those commands through a narrow sudoers rule (`docs/examples/sudoers.example`) or leave them to a human; never give the daemon a general `sudo`.

Disable: `sudo bash enforcer/install.sh uninstall` (keeps the ledgers) or `... uninstall --purge` (also deletes the audit trail, users and groups).

## What was tested (`tests/isolated`, rootless user+network namespace, real distinct uids 1001/1002/1003; the real machine is untouched)

Agent uid cannot list/read the store, the integrity key or the TOTP secret; cannot edit the enforcer code or the policy; cannot write the protected target; cannot reach the approve socket; cannot approve or grant through its own socket; a wrong or replayed code is refused; the full workflow (plan → rehearsed rollback → human gates → human operation approval → gate ALLOWED → enforcer executes) works; a candidate file swapped after the human reviewed it (including after propose, before approve) voids the approval; an approval is single use (an executed request cannot be replayed and a re-proposal needs a fresh human code); a new plan voids it; `plan` changes nothing; `uninstall` keeps the ledgers and `--purge` removes them. Also measured: a 0600 Unix socket is unreachable by another uid; a TCP listener on 127.0.0.1 IS reachable by any local uid and by `--network host` containers (so localhost binding is never called isolation); a default-bridge container and a second network namespace cannot reach it.

## Limits (stated, not hidden)

- Root, a kernel exploit, physical access and the human's own account are outside the boundary. Same-uid agent and human = no boundary.
- The enforcer runs typed operations only; each needs the OS rights it asks for. An unknown command is refused, not run.
- Evidence is collected on the machine the daemon runs on. Remote servers are UNKNOWN until a collector runs on them (no remote collection exists in 3.0.0).
- Not tested on a real systemd host in this release (the unit file is generated and syntax-reviewed only); the rehearsal covers layout, permissions, sockets and workflow.
