"""ISOLATED_ENFORCEMENT rehearsal in a rootless user + network namespace with REAL distinct uids (kernel-enforced permissions).

Nothing on the real machine is installed or changed: install.sh runs with --root and --skip-system into a temp dir.
Skipped (never reported as passed) if unprivileged user namespaces with a subuid range are unavailable."""
import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
UNSHARE = ["unshare", "--user", "--map-users=auto", "--map-groups=auto", "--map-root-user", "--net"]


def available():
    if not (shutil.which("unshare") and shutil.which("newuidmap") and shutil.which("ip")):
        return False
    try:
        return subprocess.run(UNSHARE + ["true"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(available(), "rootless user namespaces with a subuid range are not available: isolated rehearsal NOT run")
class Isolated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p = subprocess.run(UNSHARE + [sys.executable, os.path.join(HERE, "scenario.py")], capture_output=True, text=True, timeout=240)
        line = next((l for l in p.stdout.splitlines() if l.startswith("RESULT ")), None)
        cls.err = p.stderr[-2000:]
        cls.r = json.loads(line[7:]) if line else {}

    def test_scenario_ran(self):
        self.assertTrue(self.r, self.err)

    def test_every_check_holds(self):
        bad = {k: v for k, v in self.r.items() if v is not True}
        self.assertEqual(bad, {}, self.err)

    def test_key_properties_are_present(self):
        for k in ("agent_cannot_read_integrity_key", "agent_cannot_reach_approve_socket", "agent_cannot_approve_through_its_own_socket", "wrong_totp_refused",
                  "replayed_totp_refused", "plan_change_voids_approval", "swapped_candidate_voids_approval", "enforcer_executes_the_approved_typed_operation",
                  "agent_cannot_write_protected_target", "other_network_namespace_cannot_reach_loopback_listener", "loopback_tcp_IS_reachable_by_another_local_uid"):
            self.assertIn(k, self.r)


if __name__ == "__main__":
    unittest.main()
