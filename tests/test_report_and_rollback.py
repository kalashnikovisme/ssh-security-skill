import os
import tempfile
import unittest
import helpers
from helpers import CANARY_FPR, CANARY_PRIVATE, CANARY_PUB, CANARY_TOKEN
import report_lint
import rollback_guard
import argparse


class ReportLint(unittest.TestCase):
    def kinds(self, text):
        return {k for k, _ in report_lint.scan_text(text)}

    def test_catches_identifying_and_secret_data(self):
        self.assertIn("private-key-block", self.kinds(CANARY_PRIVATE))
        self.assertIn("fingerprint", self.kinds("fp " + CANARY_FPR))
        self.assertIn("public-key-blob", self.kinds(CANARY_PUB))
        self.assertIn("token", self.kinds(CANARY_TOKEN))
        self.assertIn("non-documentation-ip", self.kinds("server at 8.8.4.4"))
        self.assertIn("non-documentation-ip", self.kinds("server at 10.1.2.3"))
        self.assertIn("real-looking-hostname", self.kinds("host prod-db.mycompany.com"))
        self.assertIn("email", self.kinds("contact admin@mycompany.com"))
        self.assertIn("credential-assignment", self.kinds("password = hunter2hunter2"))

    def test_allows_documentation_values(self):
        clean = "server-a at 192.0.2.10 and 198.51.100.4, 203.0.113.9, 2001:db8::1, host app.example.com, see https://www.openssh.com/security.html and OpenSSH_9.6p1"
        self.assertEqual(report_lint.scan_text(clean), [])

    def test_templates_and_examples_are_clean(self):
        for base in ("templates", "examples"):
            d = os.path.join(helpers.SKILL, base)
            for f in sorted(os.listdir(d)):
                with self.subTest(file=f):
                    self.assertEqual(report_lint.scan_file(os.path.join(d, f)), [])


class RollbackTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        p = lambda n: os.path.join(self.d.name, n)
        self.target, self.cand, self.bak, self.confirm = p("sshd_config"), p("cand"), p("bak"), p("confirmed")
        open(self.target, "w").write("GOOD\n")
        open(self.cand, "w").write("NEW\n")
        self.reload_log = p("reloads")

    def tearDown(self):
        self.d.cleanup()

    def args(self, validate, reload_ok=True, execute=True, seconds=1):
        reload_cmd = "python3 -c \"open(r'%s','a').write('r')\"" % self.reload_log if reload_ok else "python3 -c \"import sys;sys.exit(1)\""
        return argparse.Namespace(mode="apply", target=self.target, candidate=self.cand, backup_dir=self.bak,
                                  validate_cmd=validate, reload_cmd=reload_cmd, confirm_file=self.confirm,
                                  confirm_seconds=seconds, poll=0.05, execute=execute)

    def content(self):
        return open(self.target).read()

    def test_dry_run_changes_nothing(self):
        rc = rollback_guard.apply(self.args("true", execute=False))
        self.assertEqual((rc, self.content()), (0, "GOOD\n"))
        self.assertFalse(os.path.exists(self.bak))

    def test_invalid_candidate_never_touches_target(self):
        rc = rollback_guard.apply(self.args("false"))
        self.assertEqual((rc, self.content()), (2, "GOOD\n"))

    def test_no_confirmation_restores_working_state(self):
        rc = rollback_guard.apply(self.args("true"))
        self.assertEqual((rc, self.content()), (3, "GOOD\n"))
        self.assertEqual(open(self.reload_log).read(), "rr")   # reloaded for the change AND for the restore

    def test_failed_reload_restores_immediately(self):
        rc = rollback_guard.apply(self.args("true", reload_ok=False))
        self.assertEqual((rc, self.content()), (3, "GOOD\n"))

    def test_confirmation_keeps_change(self):
        import threading, time
        threading.Timer(0.3, lambda: open(self.confirm, "w").close()).start()
        rc = rollback_guard.apply(self.args("true", seconds=3))
        self.assertEqual((rc, self.content()), (0, "NEW\n"))
        self.assertEqual(open(os.path.join(self.bak, "sshd_config.bak")).read(), "GOOD\n")

    def test_manual_restore(self):
        rollback_guard.apply(self.args("true", seconds=0))
        open(self.target, "w").write("BROKEN\n")
        rollback_guard.restore(argparse.Namespace(target=self.target, backup_dir=self.bak, reload_cmd="true", execute=True))
        self.assertEqual(self.content(), "GOOD\n")


if __name__ == "__main__":
    unittest.main()
