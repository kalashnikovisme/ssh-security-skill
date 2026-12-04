# Preventing lockout and rolling back

## Before any risky change (all, or stop)

- [ ] The user has an existing working SSH session and keeps it open.
- [ ] A new independent connection works (separate terminal, fresh process).
- [ ] Fallback access exists, checked by the user: provider console/KVM/serial, rescue/recovery mode. (You never receive cloud credentials.)
- [ ] The config candidate validates with the installed binary: `sshd -t -f <candidate>`.
- [ ] A backup of the config exists (made by the user or with `rollback_guard.py`, which does not print contents).
- [ ] The rollback plan is written (`templates/rollback-plan.md`) and was tested in a test environment.
- [ ] Optional dead-man switch (approved): `rollback_guard.py apply ... --confirm-seconds N` restores automatically unless the user confirms from a **new** session.

If fallback access does not exist: **do not change the main SSH service.** Propose creating fallback first.

## Applying with automatic rollback

Dry run first (default, shows the plan): `python3 scripts/rollback_guard.py apply --target /etc/ssh/sshd_config.d/50-hardening.conf --candidate ./candidate.conf --backup-dir ./backup --validate-cmd 'sshd -t -f {file}' --reload-cmd 'systemctl reload sshd' --confirm-file ./confirmed --confirm-seconds 180`. Only after explicit approval of exactly that command add `--execute`. The user then logs in from a new session and creates the confirm file. No file in time (or reload failure) = automatic restore + reload. Note: a reload keeps existing sessions alive; a bad config is rejected by validation first.

Validate against the right file: `sshd -t -f` checks `Include`d snippets too. Remember the first-match-wins rule of `sshd_config` when adding drop-in files.

## Rollback

1. Stop further changes. Tell the user what you saw (statuses only).
2. If sshd still accepts sessions: `rollback_guard.py restore ...` (dry-run, then approved `--execute`).
3. If locked out: the user uses console/rescue mode and restores the backup copy themselves; you provide the exact steps. Do not ask for console credentials.
4. Re-verify with a fresh connection; run Verify mode; document in the report.
5. Changed host key warnings: **stop** and treat as a possible attack; do not clear `known_hosts` or disable checking.

## Rollback must be tested

Test restore in the test environment first (this repo's tests do this with `rollback_guard.py` against throwaway files).

## DigitalOcean Console changes

Rollback of the console scenario (delete the `droplet-agent.service.d` drop-in and restart the agent; stop the console sshd; delete the `inet do_console` table only; restore sshd configs with `rollback_guard.py`) and the Recovery Console emergency steps are in `integrations/digitalocean.md` sections 5 and 7. The user can do them without Claude Code or Codex.
