# Backups over SSH (restic, Borg, rsync, scp/sftp, database dumps)

Backups are often forgotten consumers and are the hardest to notice when broken. Identify: tool, client version, transport (`sftp:`/`ssh://` backends use the system `ssh` or an internal library), schedule (cron, systemd timers), which account/key, retention, and last successful restore test.

- restic `sftp:` backend and Borg `ssh://` use the system OpenSSH; check `ssh -V` for the **user the job runs as**, plus `ssh -Q kex`.
- rsync/scp/sftp: same client; `scp` may use SFTP protocol under the hood in recent versions: forced-command or chroot setups may need re-testing.
- Restrictions often present: `command="borg serve ..."` or SFTP chroot in server-side key options (the user manages them; you do not read `authorized_keys`).
- Hardening that breaks them: disabling SFTP subsystem, `ForceCommand`, `AllowUsers`, tighter `MaxSessions`, removing legacy MAC/KEX that an old client needs.
- Test: backup and **restore** of synthetic data to a test repository through the new path; check exit codes. Verify last real backup time through the tool's metadata (e.g. snapshot list timestamps), not by reading repository secrets.
- Never put repository passphrases on command lines or in reports.
