import os
import tempfile
import unittest
import helpers  # noqa: F401
import state_store
import compat
import advisory


def full_ready(st, alias="server-a"):
    st.record(alias, "audit_complete", "PASS"); st.record(alias, "plan_complete", "PASS")
    st.set_plan(alias, "h1")
    st.approve(alias, "test", ["systemctl start sshd-test"])
    for t in state_store.REQUIRED_TESTS:
        st.record(alias, t, "PASS")
    for g in state_store.GATES:
        st.confirm(alias, g)
    st.approve(alias, "upgrade", ["apt install openssh-server"], "h1")


class StateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "state.json")
        self.st = state_store.Store(self.path)

    def tearDown(self):
        self.dir.cleanup()

    def test_audit_is_read_only_and_audit_approval_does_not_allow_install(self):
        ok, why = self.st.authorize("server-a", "audit", "ssh -V")
        self.assertTrue(ok)
        ok, why = self.st.authorize("server-a", "audit", "apt install openssh-server")
        self.assertFalse(ok)
        self.st.approve("server-a", "audit", ["ssh -V"])  # even an audit approval...
        self.assertFalse(self.st.authorize("server-a", "audit", "apt install openssh-server")[0])
        self.assertFalse(self.st.authorize("server-a", "upgrade", "apt install openssh-server")[0])

    def test_approval_is_scoped_to_server_stage_and_exact_command(self):
        self.st.set_plan("server-a", "h1")
        self.st.approve("server-a", "upgrade", ["apt install openssh-server"], "h1")
        self.assertTrue(self.st.authorize("server-a", "upgrade", "apt install openssh-server")[0])
        self.assertFalse(self.st.authorize("server-b", "upgrade", "apt install openssh-server")[0])
        self.assertFalse(self.st.authorize("server-a", "test", "apt install openssh-server")[0])
        self.assertFalse(self.st.authorize("server-a", "upgrade", "apt install openssh-server curl")[0])
        self.assertFalse(self.st.authorize("server-a", "upgrade", "systemctl restart sshd")[0])

    def test_forbidden_commands_cannot_be_approved(self):
        with self.assertRaises(PermissionError):
            self.st.approve("server-a", "test", ["cat ~/.ssh/id_ed25519"])
        self.assertFalse(self.st.authorize("server-a", "test", "ssh-add -l")[0])

    def test_plan_change_voids_approvals(self):
        self.st.set_plan("server-a", "h1")
        self.st.approve("server-a", "upgrade", ["apt install x"], "h1")
        self.st.set_plan("server-a", "h2")
        self.assertFalse(self.st.authorize("server-a", "upgrade", "apt install x")[0])

    def test_upgrade_blocked_until_everything_done(self):
        ok, bl = self.st.can_enter("server-a", "upgrade")
        self.assertFalse(ok)
        self.assertGreater(len(bl), 10)
        full_ready(self.st)
        self.assertEqual(self.st.can_enter("server-a", "upgrade"), (True, []))

    def test_failed_test_blocks_upgrade(self):
        full_ready(self.st)
        self.st.record("server-a", "negative_auth", "FAIL")
        ok, bl = self.st.can_enter("server-a", "upgrade")
        self.assertFalse(ok)
        self.assertTrue(any("negative_auth" in b for b in bl))

    def test_not_tested_and_blocked_are_never_pass(self):
        full_ready(self.st)
        for status in ("NOT TESTED", "BLOCKED"):
            self.st.record("server-a", "integrations", status)
            self.assertFalse(self.st.can_enter("server-a", "upgrade")[0], status)

    def test_missing_backup_access_blocks_migration(self):
        full_ready(self.st)
        s = self.st.server("server-a"); del s["gates"]["console_access_verified_by_user"]
        ok, bl = self.st.can_enter("server-a", "upgrade")
        self.assertFalse(ok)
        self.assertTrue(any("console_access" in b for b in bl))

    def test_not_applicable_requires_reason(self):
        with self.assertRaises(ValueError):
            self.st.record("server-a", "scp_sftp", "NOT APPLICABLE")

    def test_legacy_ssh_not_disabled_before_new_verified(self):
        full_ready(self.st)
        self.assertFalse(self.st.can_disable_legacy("server-a")[0])
        self.st.record("server-a", "new_service_verified", "PASS")
        ok, bl = self.st.can_disable_legacy("server-a")
        self.assertFalse(ok)                                   # no connector recorded yet
        self.assertTrue(any("no connector" in b for b in bl))
        self.st.record("server-a", "connector:github-deploy", "NOT TESTED")
        self.assertFalse(self.st.can_disable_legacy("server-a")[0])
        self.st.record("server-a", "connector:github-deploy", "PASS")
        self.st.record("server-a", "connector:kamal", "FAIL")
        self.assertFalse(self.st.can_disable_legacy("server-a")[0])
        self.st.record("server-a", "connector:kamal", "PASS")
        self.assertTrue(self.st.can_disable_legacy("server-a")[0])

    def test_resume_after_interruption(self):
        self.st.record("server-a", "audit_complete", "PASS")
        self.st.record("server-a", "plan_complete", "PASS")
        self.st.record("server-a", "existing_method_connect", "PASS")
        again = state_store.Store(self.path)           # "new process"
        r = again.resume("server-a")
        self.assertIn("existing_method_connect", r["completed"])
        self.assertIn("kex_negotiated", r["outstanding_tests"])
        self.assertEqual(r["furthest_enterable_stage"], "plan")  # test needs an explicit approval first
        if os.name != "nt":  # Windows has no POSIX modes
            self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o600")

    def test_state_holds_no_secrets_fields(self):
        full_ready(self.st)
        with open(self.path) as f:
            body = f.read()
        self.assertNotIn("PRIVATE KEY", body)


class CompatTests(unittest.TestCase):
    PQ = "mlkem768x25519-sha256"
    C = "curve25519-sha256"

    def test_netssh_without_pq_is_flagged_when_pq_required(self):
        r = compat.check([self.PQ, self.C], {"modern-client": [self.PQ, self.C], "kamal-netssh": [self.C]}, require_pq=True)
        self.assertEqual(r["clients"]["modern-client"]["status"], "PASS")
        self.assertEqual(r["clients"]["kamal-netssh"]["status"], "FAIL")

    def test_pq_only_server_breaks_classical_only_client(self):
        r = compat.check([self.PQ], {"old": [self.C]})
        self.assertEqual(r["clients"]["old"]["status"], "FAIL")
        self.assertIsNone(r["clients"]["old"]["would_negotiate"])

    def test_supported_is_not_used(self):
        r = compat.check([self.C, self.PQ], {"c": [self.C, self.PQ]})
        self.assertEqual(r["clients"]["c"]["would_negotiate"], self.C)       # first client preference wins
        self.assertIn(self.PQ, r["clients"]["c"]["common"])                  # both supported, only one used

    def test_fallback_warning_when_classical_remains(self):
        r = compat.check([self.PQ, self.C], {"c": [self.PQ]})
        self.assertTrue(any("fallback" in m for _, m in r["server"]))

    def test_experimental_and_unknown_are_never_stable(self):
        self.assertFalse(compat.is_stable("ssh-mldsa44-ed25519"))
        self.assertEqual(compat.classify("ssh-mldsa44-ed25519")["class"], "implemented-release")
        self.assertFalse(compat.is_stable("totally-new-alg@vendor.example"))
        self.assertEqual(compat.classify("totally-new-alg@vendor.example")["class"], "unknown")
        self.assertTrue(compat.is_stable("ssh-ed25519"))

    def test_legacy_flagged(self):
        r = compat.check(["diffie-hellman-group1-sha1", self.C], {"c": [self.C]})
        self.assertTrue(any(s == "FAIL" for s, _ in r["server"]))


class QuantumStrictPolicy(unittest.TestCase):
    def kinds(self, res):
        return [(s, st) for s, st, _ in res]

    def test_classical_only_kex_is_high_fail(self):
        res = compat.policy_check(["curve25519-sha256", "ecdh-sha2-nistp256"], ["ssh-ed25519"], ["ssh-ed25519"])
        self.assertIn(("High", "FAIL"), self.kinds(res))
        self.assertGreaterEqual(len([1 for s, st, m in res if "signatures" in m]), 2)

    def test_classical_half_of_hybrid_gives_no_credit(self):
        res = compat.policy_check(["sntrup761x25519-sha512", "curve25519-sha256"], [], [])
        text = " ".join(m for _, _, m in res)
        self.assertIn("no quantum protection", text)
        self.assertIn("not a NIST-standardized", text)

    def test_mlkem_hybrid_alone_has_no_kex_finding(self):
        self.assertEqual(compat.policy_check(["mlkem768x25519-sha256"], [], []), [])

    def test_signature_findings_stay_truthful(self):
        res = compat.policy_check(["mlkem768x25519-sha256"], ["ssh-ed25519"], [])
        msg = " ".join(m for _, _, m in res)
        self.assertIn("BROKEN (owner policy)", msg)
        self.assertIn("compensating controls", msg)

    def test_flags_in_data(self):
        for n in ("ssh-ed25519", "ssh-rsa", "rsa-sha2-512", "ecdsa-sha2-nistp256", "curve25519-sha256"):
            self.assertTrue(compat.quantum_vulnerable(n), n)
        self.assertFalse(compat.quantum_vulnerable("mlkem768x25519-sha256"))


class AdvisoryTests(unittest.TestCase):
    def test_distro_backport_is_patched_despite_old_upstream(self):
        v, _ = advisory.verdict("distro", installed="1:8.9p1-3ubuntu0.13", distro_fixed="1:8.9p1-3ubuntu0.10",
                                upstream_installed="8.9p1", upstream_fixed="9.8p1")
        self.assertEqual(v, "patched")

    def test_old_upstream_number_alone_is_unknown_not_vulnerable_for_distro(self):
        v, _ = advisory.verdict("distro", installed="1:8.9p1-3", upstream_installed="8.9p1", upstream_fixed="9.8p1")
        self.assertEqual(v, "unknown")

    def test_below_distro_fixed_is_vulnerable(self):
        self.assertEqual(advisory.verdict("distro", installed="1:9.6p1-3ubuntu13.4", distro_fixed="1:9.6p1-3ubuntu13.5")[0], "vulnerable")

    def test_upstream_build_uses_upstream_numbers(self):
        self.assertEqual(advisory.verdict("upstream", upstream_installed="9.7p1", upstream_fixed="9.8p1")[0], "vulnerable")
        self.assertEqual(advisory.verdict("upstream", upstream_installed="10.0p1", upstream_fixed="9.8p1")[0], "patched")

    def test_version_compare(self):
        c = advisory.compare
        self.assertEqual(c("1:9.6p1-3", "9.9p1-1"), 1)       # epoch wins
        self.assertEqual(c("9.6p1-3ubuntu13.5", "9.6p1-3ubuntu13.10"), -1)
        self.assertEqual(c("9.6p1~rc1-1", "9.6p1-1"), -1)    # tilde sorts before
        self.assertEqual(c("10.0p1-1", "9.9p1-1"), 1)


if __name__ == "__main__":
    unittest.main()
