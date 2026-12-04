#!/usr/bin/env python3
"""Apply a config file change with validation, backup and automatic rollback (stdlib only).

TRANSPARENT and SMALL on purpose. It never prints file contents. Default is a DRY RUN;
nothing changes without --execute, and --execute is only ever run after the user's
explicit approval of exactly this command (see SKILL.md).

Sequence for `apply`:
  1. validate the CANDIDATE with --validate-cmd (e.g. "sshd -t -f {file}"); abort untouched on failure
  2. copy TARGET to --backup-dir (mode 0600)
  3. replace TARGET with CANDIDATE
  4. run --reload-cmd
  5. wait up to --confirm-seconds for the confirm file, which the USER creates from a
     NEW, independent session after proving they can still log in
  6. no confirmation in time (or reload fails) -> restore the backup and reload again

Commands are split with shlex and executed WITHOUT a shell.

  rollback_guard.py apply --target T --candidate C --backup-dir D --validate-cmd '...{file}'
         --reload-cmd '...' --confirm-file F --confirm-seconds 120 [--execute]
  rollback_guard.py restore --target T --backup-dir D --reload-cmd '...' [--execute]
  rollback_guard.py prepare --target T --backup-dir D [--execute]            (take the backup BEFORE any change)
  rollback_guard.py verify  --target T --backup-dir D --validate-cmd '...{file}' --store DIR --server ALIAS
        REHEARSES the rollback and writes an automatic evidence record `rollback.tested` only if: the backup is byte-identical to the
        CURRENT target, the backup passes the validate command, and a restore into a scratch file reproduces it exactly. The record is
        tied to the target file's fingerprint: any later change of the target voids it. The reload step needs privileges and is NOT
        exercised (the record says so); `independent_access_verified` stays a separate user confirmation.
"""
import argparse
import os
import shlex
import shutil
import subprocess
import sys
import time


def run(cmd, file=None):
    argv = shlex.split(cmd)
    if file:
        argv = [a.replace("{file}", file) for a in argv]
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True).returncode == 0


def backup_path(d, target):
    return os.path.join(d, os.path.basename(target) + ".bak")


def apply(a):
    plan = ["validate candidate: %s" % a.validate_cmd, "backup %s -> %s" % (a.target, backup_path(a.backup_dir, a.target)),
            "replace target with candidate", "reload: %s" % a.reload_cmd,
            "wait %ds for confirm file %s, else restore + reload" % (a.confirm_seconds, a.confirm_file)]
    if not a.execute:
        print("DRY RUN - nothing changed. Plan:")
        for i, s in enumerate(plan, 1):
            print(" %d. %s" % (i, s))
        return 0
    if not run(a.validate_cmd, a.candidate):
        print("ABORT: candidate failed validation; target untouched")
        return 2
    os.makedirs(a.backup_dir, mode=0o700, exist_ok=True)
    bak = backup_path(a.backup_dir, a.target)
    shutil.copy2(a.target, bak)
    os.chmod(bak, 0o600)
    if os.path.exists(a.confirm_file):
        os.remove(a.confirm_file)
    shutil.copyfile(a.candidate, a.target)
    ok = run(a.reload_cmd)
    confirmed = False
    if ok:
        deadline = time.time() + a.confirm_seconds
        while time.time() < deadline:
            if os.path.exists(a.confirm_file):
                confirmed = True
                break
            time.sleep(min(1, a.poll))
    if confirmed:
        print("CONFIRMED: change kept (backup retained)")
        return 0
    shutil.copyfile(bak, a.target)
    run(a.reload_cmd)
    print("ROLLED BACK: %s" % ("reload failed" if not ok else "no confirmation in time"))
    return 3


def restore(a):
    bak = backup_path(a.backup_dir, a.target)
    if not os.path.exists(bak):
        print("no backup found")
        return 2
    if not a.execute:
        print("DRY RUN - would restore %s from %s and run: %s" % (a.target, bak, a.reload_cmd))
        return 0
    shutil.copyfile(bak, a.target)
    print("RESTORED" if run(a.reload_cmd) else "RESTORED file, but reload failed - check the service manually")
    return 0


def sha(path):
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def prepare(a):
    bak = backup_path(a.backup_dir, a.target)
    if not a.execute:
        print("DRY RUN - would copy %s to %s (mode 0600)" % (a.target, bak))
        return 0
    os.makedirs(a.backup_dir, mode=0o700, exist_ok=True)
    shutil.copy2(a.target, bak)
    os.chmod(bak, 0o600)
    print("BACKUP READY")
    return 0


def verify(a):
    import tempfile
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import evidence
    bak = backup_path(a.backup_dir, a.target)
    problems = []
    if not os.path.exists(bak):
        problems.append("no backup file")
    elif sha(bak) != sha(a.target):
        problems.append("backup differs from the current target (it would not restore the current state)")
    else:
        if a.validate_cmd and not run(a.validate_cmd, bak):
            problems.append("the backup does not pass the validate command")
        with tempfile.TemporaryDirectory() as td:
            scratch = os.path.join(td, "restored")
            shutil.copyfile(bak, scratch)
            if sha(scratch) != sha(a.target):
                problems.append("scratch restore is not identical")
    status = "OK" if not problems else "FAILED"
    b = evidence.record(a.store, a.server, "rollback.tested", "rollback_guard.py verify", {}, {"target": os.path.realpath(a.target), "target_sha256": sha(a.target) if os.path.exists(a.target) else None,
                        "problems": problems}, status, ttl=3600, inputs={"files": [a.target, bak]},
                        limitations=["restore into a scratch file only; the reload command and the real restore were not exercised",
                                     "does not prove independent access (separate user confirmation)"])
    print("%s %s" % (status, "; ".join(problems) or "rollback rehearsed (%s)" % b["id"]))
    return 0 if status == "OK" else 3


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["apply", "restore", "prepare", "verify"])
    ap.add_argument("--store")
    ap.add_argument("--server")
    ap.add_argument("--target", required=True)
    ap.add_argument("--candidate")
    ap.add_argument("--backup-dir", required=True)
    ap.add_argument("--validate-cmd")
    ap.add_argument("--reload-cmd")
    ap.add_argument("--confirm-file")
    ap.add_argument("--confirm-seconds", type=int, default=120)
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--execute", action="store_true")
    a = ap.parse_args()
    if a.mode == "apply" and not (a.candidate and a.validate_cmd and a.confirm_file):
        ap.error("apply needs --candidate, --validate-cmd and --confirm-file")
    if a.mode in ("apply", "restore") and not a.reload_cmd:
        ap.error("--reload-cmd required")
    if a.mode == "verify" and not (a.store and a.server):
        ap.error("verify needs --store and --server")
    sys.exit({"apply": apply, "restore": restore, "prepare": prepare, "verify": verify}[a.mode](a))


if __name__ == "__main__":
    main()
