# Rollback plan: <server-alias>

- **Trigger conditions:** (any failed verification, lost connection, integration failure)
- **Backup location (kept by the user / local, not shared):**
- **Fallback access (verified by user on YYYY-MM-DD):** provider console / rescue mode
- **Auto-rollback:** `rollback_guard.py` with confirm window <N>s: yes / no

## Steps

1. Stop further changes.
2. Restore config: `python3 scripts/rollback_guard.py restore --target <path> --backup-dir <dir> --reload-cmd '<reload>'` (dry run, then approved `--execute`).
3. If locked out: user uses console/rescue to restore the backup copy.
4. Verify from a **new** session; run Verify mode.
5. Record outcome in the report.

## Tested in test environment on: YYYY-MM-DD, result: PASS/FAIL
