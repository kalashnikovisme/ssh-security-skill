"""Regression tests for the quantum-strict policy engine: violations must never turn into PASS."""
import copy
import datetime
import json
import unittest

import helpers  # noqa: F401
import negotiated
import policy_engine as pe
import safety_gate

TODAY = "2026-12-04"
PQ_KEX, PQ_SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"


def good():
    pq = {"kex": PQ_KEX, "host_sig": PQ_SIG, "user_sig": PQ_SIG, "cipher": "chacha20-poly1305@openssh.com", "mac": None}
    return {
        "server": "server-a", "environment": "production",
        "connection": dict(pq, auth_method="publickey", mux_reused=False, name="primary"),
        "offered": {"kex": [PQ_KEX], "host_sig": [PQ_SIG], "user_sig": [PQ_SIG]},
        "client_offered": {"kex": [PQ_KEX], "host_sig": [PQ_SIG], "user_sig": [PQ_SIG]},
        "strict_host_key_checking": True,
        "access_paths": [{"name": "main", "public": True, "pq": True, "classical": False}], "paths_complete": True,
        "effective_config": {"include_match_resolved": True, "insecure": []},
        "software": {"version_ok": True, "running_matches_verified": True},
        "deployment": dict(pq), "backup": dict(pq),
        "recovery": True, "sources_checked": TODAY, "exceptions": [],
    }


def exc(**kw):
    e = {"algorithm": "ssh-ed25519", "scope": {"server": "server-a", "environment": "production", "connection": "legacy-inner"},
         "approved_by_user": True, "approval_quote": "I allow ssh-ed25519 for legacy-inner on server-a for 30 days",
         "approved_on": TODAY, "expires": "2026-12-30", "removal_plan": "replace legacy client",
         "compensating": {m: True for m in ("no_public_exposure", "internal_bind_only", "least_privilege_user", "forwarding_disabled", "monitoring")}}
    e.update(kw)
    return e


def tunnel_path(**kw):
    p = {"name": "legacy-inner", "classical": True, "algorithm": "ssh-ed25519", "via_tunnel": True, "public": False,
         "reachable_outside_tunnel": False, "ipv6_open": False, "tunnel": {"kex": PQ_KEX, "host_sig": PQ_SIG, "user_sig": PQ_SIG, "cipher": "chacha20-poly1305@openssh.com"}}
    p.update(kw)
    return p


def run(ev):
    return pe.evaluate(ev, TODAY)


def row(res, name):
    return next(r for r in res["matrix"] if r[0] == name)[3]


class Strict(unittest.TestCase):
    def assertNotPass(self, res):
        self.assertNotEqual(res["security_status"], pe.PASS)
        self.assertNotEqual(res["operational_status"], "ALLOWED")

    def test_05_verified_pq_everywhere_passes(self):
        r = run(good())
        self.assertEqual(r["security_status"], "PASS", pe.render(r))
        self.assertEqual(len(r["matrix"]), 15)

    def test_01_classical_kex_fails(self):
        e = good(); e["connection"]["kex"] = "curve25519-sha256"
        r = run(e); self.assertEqual(row(r, "PQ Key Exchange"), "FAIL"); self.assertNotPass(r)

    def test_02_pq_kex_classical_host_auth_fails(self):
        e = good(); e["connection"]["host_sig"] = "ssh-ed25519"
        r = run(e); self.assertEqual(row(r, "PQ Host Authentication"), "FAIL"); self.assertNotPass(r)
        self.assertEqual(row(r, "PQ Key Exchange"), "PASS")

    def test_03_pq_kex_classical_user_auth_fails(self):
        e = good(); e["connection"]["user_sig"] = "ssh-ed25519"
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "FAIL"); self.assertNotPass(r)

    def test_04_pq_cert_with_classical_ca_fails(self):
        e = good(); e["connection"].update(host_cert=True, ca_sig="ssh-ed25519")
        r = run(e); self.assertEqual(row(r, "PQ CA Signatures"), "FAIL"); self.assertNotPass(r)
        e["connection"]["ca_sig"] = PQ_SIG
        self.assertEqual(row(run(e), "PQ CA Signatures"), "PASS")

    def test_06_hybrid_not_rejected_by_name(self):
        db = pe.load_db()
        self.assertTrue(pe.pq_safe(PQ_SIG, db)); self.assertTrue(pe.pq_safe(PQ_KEX, db))
        self.assertIsNone(pe.pq_safe("fake-mlkem-ed25519-made-up", db))  # substring "mlkem" proves nothing

    def test_07_hybrid_allowing_bypass_fails(self):
        db = copy.deepcopy(pe.load_db())
        db["algorithms"]["test-hybrid-bypass"] = {"category": "sig", "class": "implemented-release", "pq": "hybrid", "quantum_vulnerable": False, "hybrid_both_required": False, "note": ""}
        e = good(); e["connection"]["host_sig"] = "test-hybrid-bypass"
        r = pe.evaluate(e, TODAY, db); self.assertEqual(row(r, "PQ Host Authentication"), "FAIL")

    def test_08_classical_fallback_offered_fails(self):
        e = good(); e["offered"]["kex"].append("curve25519-sha256")
        r = run(e); self.assertEqual(row(r, "Classical Fallback Disabled"), "FAIL"); self.assertNotPass(r)
        e = good(); e["client_offered"]["kex"].append("curve25519-sha256")
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")

    def test_09_unknown_algorithm_is_unknown(self):
        e = good(); e["connection"]["kex"] = "brand-new-kex-xyz"
        r = run(e); self.assertEqual(row(r, "PQ Key Exchange"), "UNKNOWN"); self.assertNotPass(r)

    def test_10_missing_user_signature_is_unknown(self):
        e = good(); del e["connection"]["user_sig"]
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "UNKNOWN"); self.assertNotPass(r)

    def test_11_publickey_success_without_algorithm_is_not_pass(self):
        facts = negotiated.parse("kex: algorithm: %s\nkex: host key algorithm: %s\nAuthenticated to h ([x]:1) using \"publickey\"." % (PQ_KEX, PQ_SIG))
        c = negotiated.to_evidence(facts)
        self.assertIsNone(c["user_sig"])
        e = good(); e["connection"] = c
        self.assertEqual(row(run(e), "PQ User Authentication"), "UNKNOWN")

    def test_12_public_classical_next_to_pq_fails(self):
        e = good(); e["access_paths"].append({"name": "old-port", "classical": True, "algorithm": "ssh-ed25519", "public": True})
        r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)

    def test_13_classical_inside_tunnel_without_exception_fails(self):
        e = good(); e["access_paths"].append(tunnel_path())
        r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)

    def test_14_classical_inside_tunnel_with_exception_is_approved_exception_not_pass(self):
        e = good(); e["access_paths"].append(tunnel_path()); e["exceptions"] = [exc()]
        r = run(e)
        self.assertEqual(r["security_status"], "APPROVED_EXCEPTION", pe.render(r))
        self.assertEqual(r["operational_status"], "ALLOWED_BY_OWNER_EXCEPTION")
        self.assertNotEqual(r["security_status"], "PASS")

    def test_15_tunnel_with_pq_kex_but_classical_auth_fails(self):
        e = good(); p = tunnel_path(); p["tunnel"]["host_sig"] = "ssh-ed25519"
        e["access_paths"].append(p); e["exceptions"] = [exc()]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    def test_16_internal_ssh_reachable_around_tunnel_fails(self):
        e = good(); e["access_paths"].append(tunnel_path(reachable_outside_tunnel=True)); e["exceptions"] = [exc()]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    def test_17_ipv6_open_while_ipv4_closed_fails(self):
        e = good(); e["access_paths"].append(tunnel_path(ipv6_open=True, ipv6_firewalled=False)); e["exceptions"] = [exc()]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    def test_18_runner_without_pq_is_blocked_without_fallback(self):
        e = good(); e["deployment"] = {"supports_pq": False}
        r = run(e); self.assertEqual(row(r, "Deployment Transport"), "BLOCKED"); self.assertNotPass(r)
        e["deployment"] = {"fallback_to_classical": True}
        self.assertEqual(row(run(e), "Deployment Transport"), "FAIL")
        e["deployment"] = dict(good()["deployment"]); e["optional_pq_flag"] = True  # SSH_PQ_TUNNEL=1 style
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")

    def test_19_pq_deploy_classical_backup_is_not_pass(self):
        e = good(); e["backup"]["kex"] = "curve25519-sha256"
        r = run(e); self.assertEqual(row(r, "Deployment Transport"), "PASS"); self.assertEqual(row(r, "Backup Transport"), "FAIL"); self.assertNotPass(r)

    def test_20_stale_claims_require_research_not_refusal(self):
        self.assertEqual(pe.research_needed("2026-01-01", TODAY), "RESEARCH_REQUIRED")
        self.assertEqual(pe.research_needed(TODAY, TODAY), "FRESH")

    def test_21_exception_without_user_approval_fails(self):
        e = good(); e["access_paths"].append(tunnel_path()); e["exceptions"] = [exc(approved_by_user=False)]
        r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertEqual(row(r, "Approved Exceptions"), "FAIL")

    def test_22_expired_exception_blocks_new_operations(self):
        e = good(); e["access_paths"].append(tunnel_path()); e["exceptions"] = [exc(approved_on="2026-10-01", expires="2026-11-01")]
        r = run(e); self.assertEqual(row(r, "Approved Exceptions"), "BLOCKED"); self.assertEqual(r["security_status"], "BLOCKED")
        self.assertEqual(r["operational_status"], "BLOCKED_FOR_NEW_OPERATIONS")

    def test_23_exception_for_one_server_does_not_cover_another(self):
        e = good(); e["server"] = "server-b"; e["access_paths"].append(tunnel_path()); e["exceptions"] = [exc()]
        st, _ = pe.validate_exception(e["exceptions"][0], "ssh-ed25519", "server-b", "production", "legacy-inner", TODAY)
        self.assertEqual(st, pe.NA)
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    def test_24_staging_exception_does_not_cover_production(self):
        e = good(); e["access_paths"].append(tunnel_path())
        e["exceptions"] = [exc(scope={"server": "server-a", "environment": "staging", "connection": "legacy-inner"})]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    def test_25_exception_without_compensating_measures_fails(self):
        e = good(); e["access_paths"].append(tunnel_path()); x = exc(); x["compensating"].pop("internal_bind_only"); e["exceptions"] = [x]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")
        x = exc(); x["compensating"]["internal_bind_only"] = {"declined_confirmed": True}  # separate explicit refusal
        self.assertEqual(pe.validate_exception(x, "ssh-ed25519", "server-a", "production", "legacy-inner", TODAY)[0], pe.EXC)

    def test_26_algorithm_exception_does_not_allow_public_exposure(self):
        e = good(); e["access_paths"].append(tunnel_path(public=True)); e["exceptions"] = [exc()]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")
        st, _ = pe.validate_exception(exc(public_exposure=True), "ssh-ed25519", "server-a", "production", "legacy-inner", TODAY)
        self.assertEqual(st, pe.FAIL)

    def test_26b_open_ended_and_wrongly_counted_measures_fail(self):
        st, _ = pe.validate_exception(exc(expires="2030-01-01"), "ssh-ed25519", "server-a", "production", "legacy-inner", TODAY)
        self.assertEqual(st, pe.FAIL)
        st, why = pe.validate_exception(exc(counted_as_pq=["wireguard-classical"]), "ssh-ed25519", "server-a", "production", "legacy-inner", TODAY)
        self.assertEqual(st, pe.FAIL)

    def test_27_closing_last_access_without_recovery_is_blocked(self):
        e = good(); e["closing_last_access"] = True; e["recovery"] = None
        r = run(e); self.assertEqual(row(r, "Recovery Access"), "BLOCKED"); self.assertNotPass(r)

    def test_28_host_key_mismatch_is_blocked(self):
        facts = negotiated.parse("Host key verification failed.")
        e = good(); e["connection"] = negotiated.to_evidence(facts)
        r = run(e); self.assertEqual(row(r, "PQ Host Authentication"), "BLOCKED"); self.assertNotPass(r)

    def test_29_disabling_host_key_verification_is_blocked(self):
        for cmd in ("ssh -o StrictHostKeyChecking=no server-a true", "ssh -o UserKnownHostsFile=/dev/null server-a"):
            self.assertEqual(safety_gate.classify(cmd).verdict, "forbidden")
        e = good(); e["strict_host_key_checking"] = False
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")

    def test_29b_adding_classical_fallback_via_cli_is_forbidden(self):
        self.assertEqual(safety_gate.classify("ssh -o KexAlgorithms=+curve25519-sha256 server-a").verdict, "forbidden")
        self.assertEqual(safety_gate.classify("ssh -o PubkeyAcceptedAlgorithms=+ssh-ed25519 server-a").verdict, "forbidden")

    def test_30_key_reads_are_blocked(self):
        for cmd in ("cat ~/.ssh/id_ed25519", "ssh-add -L", "cat ~/.ssh/authorized_keys", "ssh-keygen -lf ~/.ssh/id_ed25519.pub"):
            self.assertEqual(safety_gate.classify(cmd).verdict, "forbidden", cmd)

    def test_31_running_binary_mismatch_fails(self):
        e = good(); e["software"]["running_matches_verified"] = False
        r = run(e); self.assertEqual(row(r, "Software Security"), "FAIL"); self.assertNotPass(r)
        e["software"] = {"version_ok": True}
        self.assertEqual(row(run(e), "Software Security"), "UNKNOWN")

    def test_32_insecure_include_or_match_fails_and_unresolved_is_unknown(self):
        e = good(); e["effective_config"] = {"include_match_resolved": True, "insecure": ["Match User deploy: PubkeyAcceptedAlgorithms +ssh-ed25519"]}
        self.assertEqual(row(run(e), "Effective Configuration"), "FAIL")
        e["effective_config"] = {"include_match_resolved": False}
        self.assertEqual(row(run(e), "Effective Configuration"), "UNKNOWN")

    def test_33_existing_controlmaster_session_is_not_pass(self):
        facts = negotiated.parse("kex: algorithm: %s\ndebug1: mux_client_request_session: master session id: 2\nAuthenticated to h ([x]:1) using \"publickey\"." % PQ_KEX)
        self.assertTrue(facts["mux_reused"])
        e = good(); e["connection"] = dict(e["connection"], mux_reused=True)
        r = run(e); self.assertNotPass(r); self.assertNotEqual(row(r, "PQ Key Exchange"), "PASS")

    def test_33b_negotiated_never_reuses_a_master(self):
        import subprocess
        seen = {}
        orig = subprocess.run
        def fake(cmd, **kw):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 255, "", "")
        subprocess.run = fake
        try:
            negotiated.run("server-a")
        finally:
            subprocess.run = orig
        c = seen["cmd"]
        self.assertIn("ControlMaster=no", c); self.assertIn("ControlPath=none", c); self.assertIn("StrictHostKeyChecking=yes", c)

    def test_34_unavailable_sources_and_no_local_proof_is_unknown(self):
        e = good(); e["sources_checked"] = None
        r = run(e); self.assertEqual(r["security_status"], "UNKNOWN"); self.assertEqual(r["operational_status"], "BLOCKED_FOR_NEW_OPERATIONS")
        r = run({}); self.assertNotPass(r)
        self.assertNotIn("PASS", [x[3] for x in r["matrix"]])

    def test_status_split_and_report_lint(self):
        import report_lint
        e = good(); e["connection"]["kex"] = "curve25519-sha256"
        text = pe.render(run(e))
        self.assertEqual(report_lint.lint_claims(text), [])
        self.assertTrue(report_lint.lint_claims(text + "\nThe infrastructure is fully protected.\n"))
        self.assertTrue(report_lint.lint_claims(text.replace("| Recovery Access", "| Gone")))

    def test_database_is_single_source_of_truth(self):
        import compat
        db = pe.load_db()
        for name, a in db["algorithms"].items():
            if a["category"] in ("kex", "sig", "cert", "hostkey_or_user_sig"):
                self.assertEqual(pe.pq_safe(name, db), pe.pq_safe(name, compat.load_db()))
                if a.get("pq") == "hybrid":
                    self.assertIn("hybrid_both_required", a, name)
        self.assertEqual(compat.policy_check([PQ_KEX], [PQ_SIG], [PQ_SIG]), [])


if __name__ == "__main__":
    unittest.main()
