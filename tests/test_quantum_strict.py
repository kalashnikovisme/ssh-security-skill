"""Regression + adversarial tests for the quantum-strict policy engine (schema 3): violations must never turn into PASS.

`run()` evaluates with trusted=True ONLY to test the rules themselves; the provenance gate is tested separately
(test_hand_written_json_never_passes). Exceptions are always verified against a REAL consent ledger in a temp store.
"""
import copy
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import helpers  # noqa: F401
import evidence
import negotiated
import policy_engine as pe
import safety_gate

TODAY = "2026-12-04"
PQ_KEX, PQ_SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"
CHACHA = "chacha20-poly1305@openssh.com"
MEAS = ("no_public_exposure", "internal_bind_only", "least_privilege_user", "forwarding_disabled", "monitoring")


def conn(**kw):
    c = {"name": "primary", "outcome": "authenticated", "kex": PQ_KEX, "host_sig": PQ_SIG,
         "cipher_c2s": {"cipher": CHACHA, "mac": None}, "cipher_s2c": {"cipher": CHACHA, "mac": None},
         "auth_stages": [{"method": "publickey", "signature_performed": True, "sig_algorithm": PQ_SIG, "succeeded": True}],
         "auth_final_success": True, "mux_reused": False, "mux_disabled": True,
         "host_cert": {"present": False, "ca_sig": None}, "user_cert": {"present": False, "ca_sig": None}}
    c.update(kw)
    return c


def good():
    return {
        "schema": 3, "server": "server-a", "environment": "production",
        "connection": conn(),
        "offered": {"kex": [PQ_KEX], "host_sig": [PQ_SIG], "user_sig": [PQ_SIG]},
        "client_offered": {"kex": [PQ_KEX], "host_sig": [PQ_SIG], "user_sig": [PQ_SIG]},
        "strict_host_key_checking": True, "optional_pq_flag": False,
        "access_paths": [{"name": "main", "classical": False, "public": True, "reachable_outside_tunnel": False, "ipv6_open": False,
                          "ipv6_firewalled": True, "connection": conn()}],
        "paths_proof": {"listeners_ipv4": True, "listeners_ipv6": True, "firewall_ipv4": True, "firewall_ipv6": True, "other_paths_user_confirmed": True},
        "effective_config": {"include_match_resolved": True, "insecure": []},
        "software": {"version_ok": True, "running_matches_verified": True},
        "deployment": dict(conn(), fallback_to_classical=False), "backup": dict(conn(), fallback_to_classical=False),
        "recovery": True, "closing_last_access": False, "sources_checked": TODAY, "exceptions": [],
    }


def tunnel_path(**kw):
    p = {"name": "legacy-inner", "classical": True, "algorithm": "ssh-ed25519", "via_tunnel": True, "public": False,
         "reachable_outside_tunnel": False, "ipv6_open": False, "ipv6_firewalled": True, "tunnel": conn()}
    p.update(kw)
    return p


def run(ev, ledger=None, today=TODAY):
    return pe.evaluate(ev, today, trusted=True, ledger=ledger)


def row(res, name):
    return next(r for r in res["matrix"] if r[0] == name)[3]


class ExcEnv:
    """A real temp store with a real consent ledger; the test plays the human who typed the code."""

    def __init__(self):
        self.d = tempfile.mkdtemp(prefix="sshsec-t-")
        self.fixture = os.path.join(self.d, "fixture.conf")
        open(self.fixture, "w").write("fixture\n")
        evidence.Ledger(self.d, "consents").append({"kind": "node_binding", "granted_on": TODAY, "expires_on": "2026-12-30",
                                                    "payload": {"server": "server-a", "node": evidence.node_id(self.d)}})
        self.exc = {"algorithm": "ssh-ed25519", "scope": {"server": "server-a", "environment": "production", "connection": "legacy-inner"},
                    "service": "legacy-inner-sshd", "access_path": "via PQ tunnel only", "operations": ["deploy"], "reason": "legacy client",
                    "risk_assessment": "classical key inside PQ tunnel", "expires": "2026-12-30", "approved_on": TODAY,
                    "removal_plan": "replace legacy client"}

    def consent(self, kind, payload, **kw):
        body = {"kind": kind, "granted_on": TODAY, "granted_at": TODAY + "T10:00:00Z", "expires_on": "2026-12-30", "payload": payload}
        body.update(kw)
        return evidence.Ledger(self.d, "consents").append(body)

    def grant(self, measures="all", public=False, **over):
        self.exc.update(over)
        dg = evidence.Trust.exception_digest(self.exc)
        self.consent("exception", {"digest": dg, "exception": self.exc, "public_exposure": public})
        for m in (MEAS if measures == "all" else measures):
            if m == "monitoring":
                self.consent("measure_attestation", {"measure": m, "server": "server-a"})
            else:
                evidence.record(self.d, "server-a", "measure.%s" % m, "test", {}, {"holds": True}, "OK", inputs={"files": [self.fixture]})
        return self

    def decline(self, m):
        self.consent("decline", {"digest": evidence.Trust.exception_digest(self.exc), "measure": m})

    def ev(self, base=None):
        ev = base or good()
        ev["access_paths"].append(tunnel_path())
        a, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        ev["exceptions"] = a["exceptions"]
        return ev

    def trust(self):
        return evidence.Trust(self.d, TODAY)

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


class Strict(unittest.TestCase):
    def assertNotPass(self, res):
        self.assertNotEqual(res["security_status"], pe.PASS)
        self.assertNotEqual(res["operational_status"], "ALLOWED")

    def exc_env(self, **kw):
        e = ExcEnv().grant(**kw)
        self.addCleanup(e.close)
        return e

    # ---- baseline
    def test_verified_pq_everywhere_passes(self):
        r = run(good())
        self.assertEqual(r["security_status"], "PASS", pe.render(r))
        self.assertEqual(len(r["matrix"]), 15)

    def test_hand_written_json_never_passes(self):
        r = pe.evaluate(good(), TODAY)                       # trusted defaults to False
        self.assertNotPass(r)
        self.assertIn("UNVERIFIED_INPUT", r["note"])
        out = subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "policy_engine.py"), "evaluate", "/dev/stdin", "--today", TODAY],
                             input=json.dumps(good()), capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)

    def test_01_classical_kex_fails(self):
        e = good(); e["connection"]["kex"] = "curve25519-sha256"
        r = run(e); self.assertEqual(row(r, "PQ Key Exchange"), "FAIL"); self.assertNotPass(r)

    def test_02_pq_kex_classical_host_auth_fails(self):
        e = good(); e["connection"]["host_sig"] = "ssh-ed25519"
        r = run(e); self.assertEqual(row(r, "PQ Host Authentication"), "FAIL"); self.assertNotPass(r)

    def test_03_pq_kex_classical_user_auth_fails(self):
        e = good(); e["connection"]["auth_stages"][0]["sig_algorithm"] = "ssh-ed25519"
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "FAIL"); self.assertNotPass(r)

    def test_04_cert_ca_signatures_checked_independently(self):
        e = good(); e["connection"]["host_cert"] = {"present": True, "ca_sig": PQ_SIG}
        self.assertEqual(row(run(e), "PQ CA Signatures"), "PASS")
        e["connection"]["user_cert"] = {"present": True, "ca_sig": "ssh-ed25519"}      # user CA classical, host CA PQ
        r = run(e); self.assertEqual(row(r, "PQ CA Signatures"), "FAIL"); self.assertNotPass(r)
        e["connection"]["user_cert"] = {"present": True, "ca_sig": None}                # CA algorithm unproven
        self.assertEqual(row(run(e), "PQ CA Signatures"), "UNKNOWN")

    def test_05_ca_key_type_is_not_signature_algorithm(self):
        # a certificate name (key type) is not a valid CA *signature algorithm* role
        e = good(); e["connection"]["host_cert"] = {"present": True, "ca_sig": "ssh-mldsa44-ed25519-cert"}
        r = run(e); self.assertNotEqual(row(r, "PQ CA Signatures"), "PASS"); self.assertNotPass(r)

    def test_06_roles_hybrid_rules_and_unknown(self):
        db = pe.load_db()
        self.assertTrue(pe.pq_safe(PQ_SIG, db, "host_sig")); self.assertTrue(pe.pq_safe(PQ_KEX, db, "kex"))
        self.assertIsNone(pe.pq_safe("fake-mlkem-ed25519-made-up", db, "kex"))       # substring "mlkem" proves nothing
        self.assertIsNone(pe.pq_safe(PQ_KEX, db, "host_sig"))                         # KEX is not a signature
        self.assertIsNone(pe.pq_safe(PQ_SIG, db, "kex"))                              # signature is not a KEX
        self.assertIsNone(pe.pq_safe(CHACHA, db, "user_sig"))
        with self.assertRaises(ValueError):
            pe.pq_safe(PQ_KEX, db, "cipher")

    def test_07_hybrid_kex_and_sig_rules_are_separate(self):
        db = copy.deepcopy(pe.load_db())
        db["algorithms"]["h-kex"] = {"category": "kex", "roles": ["kex"], "class": "implemented-draft", "pq": "hybrid", "quantum_vulnerable": False,
                                     "hybrid_both_required": True, "combiner_binds_both": False, "note": ""}
        db["algorithms"]["h-sig"] = {"category": "sig", "roles": ["host_sig", "user_sig", "ca_sig"], "class": "implemented-release", "pq": "hybrid",
                                     "quantum_vulnerable": False, "hybrid_both_required": True, "pq_component_verified_required": False, "note": ""}
        self.assertFalse(pe.pq_safe("h-kex", db, "kex"))      # legacy flag alone is not a combiner proof
        self.assertFalse(pe.pq_safe("h-sig", db, "host_sig"))
        db["algorithms"]["h-kex"]["combiner_binds_both"] = True
        db["algorithms"]["h-sig"]["pq_component_verified_required"] = True
        self.assertTrue(pe.pq_safe("h-kex", db, "kex")); self.assertTrue(pe.pq_safe("h-sig", db, "host_sig"))

    def test_08_classical_fallback_offered_fails_and_empty_lists_do_not_pass(self):
        e = good(); e["offered"]["kex"].append("curve25519-sha256")
        r = run(e); self.assertEqual(row(r, "Classical Fallback Disabled"), "FAIL"); self.assertNotPass(r)
        e = good(); e["client_offered"]["kex"].append("curve25519-sha256")
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")
        for k in ("kex", "host_sig", "user_sig"):
            e = good(); e["offered"][k] = []
            r = run(e); self.assertEqual(row(r, "Classical Fallback Disabled"), "UNKNOWN"); self.assertNotPass(r)
            e = good(); e["client_offered"].pop(k)
            r = run(e); self.assertEqual(row(r, "Downgrade Protection"), "UNKNOWN"); self.assertNotPass(r)
        e = good(); e["offered"] = {}
        self.assertEqual(row(run(e), "Classical Fallback Disabled"), "UNKNOWN")

    def test_09_unknown_algorithm_is_unknown(self):
        e = good(); e["connection"]["kex"] = "brand-new-kex-xyz"
        r = run(e); self.assertEqual(row(r, "PQ Key Exchange"), "UNKNOWN"); self.assertNotPass(r)

    def test_10_missing_required_fields_are_unknown_not_pass(self):
        for path in (("connection", "kex"), ("connection", "auth_stages"), ("connection", "host_cert"), ("connection", "cipher_c2s"),
                     ("connection", "auth_final_success"), ("connection", "mux_disabled"), ("server",), ("environment",)):
            e = good(); d = e
            for k in path[:-1]:
                d = d[k]
            del d[path[-1]]
            r = run(e); self.assertNotPass(r); self.assertEqual(r["security_status"], "UNKNOWN", path)

    # ---- authentication proof (offered != accepted != performed; final success; MFA)
    def test_11_publickey_success_without_performed_signature_is_unknown(self):
        e = good(); e["connection"]["auth_stages"] = [{"method": "publickey", "signature_performed": False, "sig_algorithm": None, "succeeded": True}]
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "UNKNOWN"); self.assertNotPass(r)

    def test_11b_no_successful_final_authentication_is_not_pass(self):
        for patch in ({"auth_final_success": False}, {"outcome": "auth_denied"}, {"outcome": "unreachable"}):
            e = good(); e["connection"].update(patch)
            r = run(e); self.assertNotPass(r); self.assertNotEqual(row(r, "PQ User Authentication"), "PASS", patch)

    def test_11c_accepted_key_not_used_for_the_successful_signature(self):
        # a PQ key was offered/accepted, but the successful stage signed with a classical algorithm
        e = good(); e["connection"]["auth_stages"] = [
            {"method": "publickey", "signature_performed": False, "sig_algorithm": None, "succeeded": False},
            {"method": "publickey", "signature_performed": True, "sig_algorithm": "ssh-ed25519", "succeeded": True}]
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "FAIL"); self.assertNotPass(r)

    def test_11d_every_mfa_stage_is_checked(self):
        e = good(); e["connection"]["auth_stages"] = [
            {"method": "publickey", "signature_performed": True, "sig_algorithm": PQ_SIG, "succeeded": True},
            {"method": "keyboard-interactive", "signature_performed": False, "sig_algorithm": None, "succeeded": True}]
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "PASS")          # extra factor on top of a PQ key
        e["connection"]["auth_stages"].insert(0, {"method": "publickey", "signature_performed": True, "sig_algorithm": "ssh-ed25519", "succeeded": True})
        self.assertEqual(row(run(e), "PQ User Authentication"), "FAIL")               # an earlier classical stage still counts
        e = good(); e["connection"]["auth_stages"] = [{"method": "password", "signature_performed": False, "sig_algorithm": None, "succeeded": True}]
        self.assertEqual(row(run(e), "PQ User Authentication"), "FAIL")               # password alone is not PQ authentication
        e = good(); e["connection"]["auth_stages"].append({"method": "hostbased", "signature_performed": False, "sig_algorithm": None, "succeeded": True})
        self.assertEqual(row(run(e), "PQ User Authentication"), "FAIL")

    # ---- wrong-category inputs
    def test_12_kex_in_host_signature_field_fails(self):
        e = good(); e["connection"]["host_sig"] = PQ_KEX
        r = run(e); self.assertEqual(row(r, "PQ Host Authentication"), "FAIL"); self.assertNotPass(r)

    def test_12b_kex_in_user_signature_field_fails(self):
        e = good(); e["connection"]["auth_stages"][0]["sig_algorithm"] = PQ_KEX
        r = run(e); self.assertEqual(row(r, "PQ User Authentication"), "FAIL"); self.assertNotPass(r)

    def test_12c_signature_in_cipher_or_mac_field_fails(self):
        e = good(); e["connection"]["cipher_c2s"]["cipher"] = PQ_SIG
        r = run(e); self.assertEqual(row(r, "Symmetric Encryption"), "FAIL"); self.assertNotPass(r)
        e = good(); e["connection"]["cipher_s2c"] = {"cipher": "aes256-gcm@openssh.com", "mac": PQ_SIG}
        r = run(e); self.assertNotEqual(row(r, "Integrity Protection"), "PASS"); self.assertNotPass(r)
        e = good(); e["connection"]["cipher_c2s"] = {"cipher": "hmac-sha2-256", "mac": None}   # a MAC as a cipher
        self.assertEqual(row(run(e), "Symmetric Encryption"), "FAIL")

    def test_12d_kex_in_offered_signature_list_is_not_pass(self):
        e = good(); e["offered"]["host_sig"].append(PQ_KEX)
        r = run(e); self.assertEqual(row(r, "Classical Fallback Disabled"), "UNKNOWN"); self.assertNotPass(r)

    # ---- symmetric, both directions
    def test_13_one_direction_insecure_cipher_fails(self):
        e = good(); e["connection"]["cipher_s2c"] = {"cipher": "3des-cbc", "mac": "hmac-sha1"}
        r = run(e); self.assertEqual(row(r, "Symmetric Encryption"), "FAIL"); self.assertNotPass(r)
        e = good(); e["connection"]["cipher_c2s"] = {"cipher": "aes256-ctr", "mac": "hmac-md5"}
        self.assertEqual(row(run(e), "Integrity Protection"), "FAIL")

    def test_13b_tunnel_safe_kex_unsafe_mac_fails_in_every_place(self):
        weak = conn(cipher_c2s={"cipher": "aes256-ctr", "mac": "hmac-sha1"})
        e = good(); e["deployment"] = dict(weak, fallback_to_classical=False)
        r = run(e); self.assertEqual(row(r, "Deployment Transport"), "FAIL"); self.assertNotPass(r)
        e = good(); e["backup"] = dict(weak, fallback_to_classical=False)
        self.assertEqual(row(run(e), "Backup Transport"), "FAIL")
        ee = self.exc_env(); e = ee.ev(); e["access_paths"][-1]["tunnel"] = weak
        r = run(e, ee.trust()); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)

    # ---- network paths
    def test_14_paths_need_complete_proof(self):
        for k in ("listeners_ipv6", "firewall_ipv6", "firewall_ipv4", "listeners_ipv4", "other_paths_user_confirmed"):
            e = good(); e["paths_proof"][k] = False
            r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "UNKNOWN", k); self.assertNotPass(r)
        e = good(); del e["paths_proof"]
        self.assertEqual(row(run(e), "Network Bypass Protection"), "UNKNOWN")
        e = good(); e["paths_complete"] = True; del e["paths_proof"]                     # the old simple flag proves nothing
        self.assertEqual(row(run(e), "Network Bypass Protection"), "UNKNOWN")
        e = good(); e["access_paths"] = []
        self.assertEqual(row(run(e), "Network Bypass Protection"), "UNKNOWN")

    def test_14b_pq_claim_without_connection_proof_fails(self):
        e = good(); e["access_paths"][0] = {"name": "main", "classical": False, "pq": True, "public": True, "reachable_outside_tunnel": False,
                                            "ipv6_open": False, "ipv6_firewalled": True}
        r = run(e); self.assertNotEqual(row(r, "Network Bypass Protection"), "PASS"); self.assertNotPass(r)

    def test_14c_incomplete_path_record_is_unknown(self):
        e = good(); e["access_paths"].append({"name": "x", "classical": True})
        r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "UNKNOWN"); self.assertNotPass(r)

    def test_15_public_classical_next_to_pq_fails(self):
        e = good(); e["access_paths"].append({"name": "old-port", "classical": True, "algorithm": "ssh-ed25519", "public": True,
                                              "reachable_outside_tunnel": True, "ipv6_open": False, "ipv6_firewalled": True})
        r = run(e); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)

    def test_16_ipv6_open_while_ipv4_closed_fails(self):
        e = good(); e["access_paths"].append(tunnel_path(ipv6_open=True, ipv6_firewalled=False))
        self.assertEqual(row(run(e), "Network Bypass Protection"), "FAIL")

    # ---- transport
    def test_17_runner_without_pq_is_blocked_without_fallback(self):
        e = good(); e["deployment"] = {"supports_pq": False}
        r = run(e); self.assertEqual(row(r, "Deployment Transport"), "BLOCKED"); self.assertNotPass(r)
        e["deployment"] = {"fallback_to_classical": True}
        r = run(e); self.assertNotPass(r); self.assertNotEqual(row(r, "Deployment Transport"), "PASS")
        e = good(); e["optional_pq_flag"] = True
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")

    def test_17b_unverified_deployment_or_backup_transport_is_unknown(self):
        for k in ("deployment", "backup"):
            e = good(); e[k] = None
            r = run(e); self.assertEqual(row(r, {"deployment": "Deployment Transport", "backup": "Backup Transport"}[k]), "UNKNOWN"); self.assertNotPass(r)
            e = good(); del e[k]["fallback_to_classical"]
            self.assertEqual(row(run(e), "Deployment Transport" if k == "deployment" else "Backup Transport"), "UNKNOWN")

    def test_18_pq_deploy_classical_backup_is_not_pass(self):
        e = good(); e["backup"]["kex"] = "curve25519-sha256"
        r = run(e); self.assertEqual(row(r, "Deployment Transport"), "PASS"); self.assertEqual(row(r, "Backup Transport"), "FAIL"); self.assertNotPass(r)

    # ---- sources / dates
    def test_19_future_or_stale_or_bad_source_date_is_not_pass(self):
        for v in ("2026-12-05", "2099-01-01", "2026-11-01", None, "not-a-date", 20261204, ""):
            e = good(); e["sources_checked"] = v
            r = run(e); self.assertNotPass(r); self.assertEqual(r["security_status"], "UNKNOWN", v)
        self.assertEqual(pe.research_needed("2026-01-01", TODAY), "RESEARCH_REQUIRED")
        self.assertEqual(pe.research_needed(TODAY, TODAY), "FRESH")

    # ---- exceptions against the consent ledger
    def test_20_exception_with_verified_consent_is_approved_exception_not_pass(self):
        ee = self.exc_env()
        r = run(ee.ev(), ee.trust())
        self.assertEqual(r["security_status"], "APPROVED_EXCEPTION", pe.render(r))
        self.assertNotEqual(r["security_status"], "PASS")
        self.assertEqual(r["operational_status"], "ALLOWED_BY_OWNER_EXCEPTION")

    def test_21_agent_written_approval_fields_are_worthless(self):
        e = good(); e["access_paths"].append(tunnel_path())
        e["exceptions"] = [dict(ExcEnv().exc, approved_by_user=True, approval_quote="I allow it", consent_id="c-0",
                                compensating={m: True for m in MEAS})]
        for led in (None, ExcEnv().trust()):
            r = run(e, led); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)
        e["exceptions"][0]["compensating"] = {m: {"declined_confirmed": True} for m in MEAS}   # self-declared declines
        r = run(e, self.exc_env().trust()); self.assertNotPass(r); self.assertEqual(row(r, "Approved Exceptions"), "FAIL")

    def test_22_every_declined_measure_needs_its_own_user_confirmation(self):
        ee = self.exc_env(measures=("no_public_exposure", "internal_bind_only", "least_privilege_user", "monitoring"))
        r = run(ee.ev(), ee.trust()); self.assertEqual(row(r, "Approved Exceptions"), "FAIL")      # forwarding_disabled has no evidence
        ee.decline("forwarding_disabled")
        r = run(ee.ev(), ee.trust()); self.assertEqual(r["security_status"], "APPROVED_EXCEPTION", pe.render(r))
        ee2 = self.exc_env(measures=())                                                                # nothing evidenced at all
        r = run(ee2.ev(), ee2.trust()); self.assertEqual(row(r, "Approved Exceptions"), "FAIL")

    def test_23_changing_the_exception_after_consent_voids_it(self):
        ee = self.exc_env(); ev = ee.ev()
        ev["exceptions"][0]["operations"] = ["deploy", "shell"]                    # agent widens the scope after the user agreed
        r = run(ev, ee.trust()); self.assertNotPass(r); self.assertNotEqual(row(r, "Approved Exceptions"), "APPROVED_EXCEPTION")
        ev = ee.ev(); ev["exceptions"][0]["expires"] = "2027-12-30"
        self.assertEqual(row(run(ev, ee.trust()), "Approved Exceptions"), "FAIL")

    def test_24_expired_exception_blocks_new_operations(self):
        ee = ExcEnv(); self.addCleanup(ee.close)
        ee.grant(approved_on="2026-10-01", expires="2026-11-01")
        r = run(ee.ev(), ee.trust()); self.assertEqual(row(r, "Approved Exceptions"), "BLOCKED"); self.assertEqual(r["security_status"], "BLOCKED")
        self.assertEqual(r["operational_status"], "BLOCKED_FOR_NEW_OPERATIONS")

    def test_25_issue_date_must_exist_and_not_be_in_the_future(self):
        ee = ExcEnv(); self.addCleanup(ee.close)
        ee.grant(approved_on="2026-12-05", expires="2026-12-30")                   # consent says granted today, exception claims tomorrow
        r = run(ee.ev(), ee.trust()); self.assertEqual(row(r, "Approved Exceptions"), "FAIL")
        ee2 = ExcEnv(); self.addCleanup(ee2.close); ee2.grant(); ev = ee2.ev(); del ev["exceptions"][0]["approved_on"]
        self.assertEqual(row(run(ev, ee2.trust()), "Approved Exceptions"), "FAIL")
        ee3 = ExcEnv(); self.addCleanup(ee3.close); ee3.grant(); ev = ee3.ev(); ev["exceptions"][0]["approved_on"] = "garbage"
        self.assertEqual(row(run(ev, ee3.trust()), "Approved Exceptions"), "FAIL")

    def test_26_scope_isolation(self):
        ee = self.exc_env()
        st, _ = pe.validate_exception(ee.ev()["exceptions"][0], "ssh-ed25519", "server-b", "production", "legacy-inner", TODAY, ledger=ee.trust())
        self.assertEqual(st, pe.NA)
        ev = ee.ev(); ev["server"] = "server-b"
        self.assertNotPass(run(ev, ee.trust()))
        ev = ee.ev(); ev["environment"] = "staging"
        self.assertNotPass(run(ev, ee.trust()))
        ev = ee.ev(); ev["access_paths"][-1]["algorithm"] = "ecdsa-sha2-nistp256"      # other algorithm: not covered
        self.assertEqual(row(run(ev, ee.trust()), "Network Bypass Protection"), "FAIL")

    def test_27_algorithm_exception_is_not_a_public_or_kex_permission(self):
        ee = self.exc_env()
        ev = ee.ev(); ev["access_paths"][-1]["public"] = True
        r = run(ev, ee.trust()); self.assertEqual(row(r, "Network Bypass Protection"), "FAIL"); self.assertNotPass(r)   # user allowed the algorithm, not public access
        ev = ee.ev(); ev["connection"]["kex"] = "curve25519-sha256"
        r = run(ev, ee.trust()); self.assertEqual(row(r, "PQ Key Exchange"), "FAIL"); self.assertNotPass(r)
        ev = ee.ev(); ev["access_paths"][-1]["reachable_outside_tunnel"] = True
        self.assertEqual(row(run(ev, ee.trust()), "Network Bypass Protection"), "FAIL")
        ee2 = self.exc_env(public=True)                                                   # public flag set but no separate consent
        ev = ee2.ev(); ev["access_paths"][-1]["public"] = True
        self.assertEqual(row(run(ev, ee2.trust()), "Network Bypass Protection"), "FAIL")
        ee2.consent("public_exposure", {"digest": evidence.Trust.exception_digest(ee2.exc)})
        ev = ee2.ev(); ev["access_paths"][-1]["public"] = True
        self.assertNotEqual(row(run(ev, ee2.trust()), "Network Bypass Protection"), "FAIL")

    def test_28_wrongly_counted_measures_fail(self):
        ee = self.exc_env(); ev = ee.ev(); ev["exceptions"][0]["counted_as_pq"] = ["wireguard-classical"]
        self.assertEqual(row(run(ev, ee.trust()), "Approved Exceptions"), "FAIL")

    def test_29_tampered_ledger_blocks_everything(self):
        ee = self.exc_env()
        p = os.path.join(ee.d, "consents.jsonl")
        txt = open(p).read().replace("legacy client", "anything works")
        open(p, "w").write(txt)
        tr = ee.trust(); self.assertFalse(tr.ok)
        ev, trusted, _ = evidence.assemble(ee.d, "server-a", TODAY)
        self.assertFalse(trusted); self.assertNotPass(pe.evaluate(ev, TODAY, trusted=trusted, ledger=tr))

    # ---- recovery / config / software / mux / hostkey
    def test_30_closing_last_access_without_recovery_is_blocked(self):
        e = good(); e["closing_last_access"] = True; e["recovery"] = None
        r = run(e); self.assertEqual(row(r, "Recovery Access"), "BLOCKED"); self.assertNotPass(r)
        e = good(); del e["closing_last_access"]
        self.assertEqual(row(run(e), "Recovery Access"), "UNKNOWN")
        e = good(); e["recovery"] = "true"
        self.assertNotPass(run(e))

    def test_31_host_key_mismatch_is_blocked(self):
        e = good(); e["connection"] = conn(outcome="host_key_failed")
        r = run(e); self.assertEqual(row(r, "PQ Host Authentication"), "BLOCKED"); self.assertNotPass(r)

    def test_32_disabling_host_key_verification_is_blocked(self):
        for cmd in ("ssh -o StrictHostKeyChecking=no server-a true", "ssh -o UserKnownHostsFile=/dev/null server-a"):
            self.assertEqual(safety_gate.classify(cmd).verdict, "forbidden")
        e = good(); e["strict_host_key_checking"] = False
        self.assertEqual(row(run(e), "Downgrade Protection"), "FAIL")

    def test_33_software_needs_both_proofs(self):
        e = good(); e["software"]["running_matches_verified"] = False
        r = run(e); self.assertEqual(row(r, "Software Security"), "FAIL"); self.assertNotPass(r)
        e["software"] = {"version_ok": True}
        self.assertEqual(row(run(e), "Software Security"), "UNKNOWN")
        e["software"] = {"version_ok": "true", "running_matches_verified": "true"}
        self.assertNotPass(run(e))

    def test_34_effective_config(self):
        e = good(); e["effective_config"] = {"include_match_resolved": True, "insecure": ["Match User deploy: PubkeyAcceptedAlgorithms +ssh-ed25519"]}
        self.assertEqual(row(run(e), "Effective Configuration"), "FAIL")
        e["effective_config"] = {"include_match_resolved": False, "insecure": []}
        self.assertEqual(row(run(e), "Effective Configuration"), "UNKNOWN")

    def test_35_controlmaster_reuse_is_not_pass(self):
        for patch in ({"mux_reused": True}, {"mux_disabled": False}):
            e = good(); e["connection"].update(patch)
            r = run(e); self.assertNotPass(r); self.assertNotEqual(row(r, "PQ Key Exchange"), "PASS")
        e = good(); e["deployment"]["mux_reused"] = True            # also the deployment transport
        self.assertNotEqual(row(run(e), "Deployment Transport"), "PASS")

    def test_36_empty_and_garbage_input(self):
        for bad in ({}, [], None, "x", {"schema": 3}, {"schema": 2}):
            r = pe.evaluate(bad, TODAY, trusted=True); self.assertNotPass(r); self.assertTrue(r.get("invalid"))
            self.assertEqual(pe.exit_code(r), 5)

    def test_37_exit_codes_never_mean_allowed_unless_pass(self):
        self.assertEqual(pe.exit_code(run(good())), 0)
        for st in (pe.PARTIAL, pe.FAIL, pe.UNKNOWN, pe.BLOCKED):
            self.assertNotEqual(pe.EXIT[st], 0)
        self.assertEqual(pe.EXIT[pe.EXC], 1)

    def test_38_status_split_and_report_lint(self):
        import report_lint
        e = good(); e["connection"]["kex"] = "curve25519-sha256"
        text = pe.render(run(e))
        self.assertEqual(report_lint.lint_claims(text), [])
        self.assertTrue(report_lint.lint_claims(text + "\nThe infrastructure is fully protected.\n"))

    def test_39_database_audit(self):
        import compat
        db = pe.load_db()
        for name, a in db["algorithms"].items():
            self.assertTrue(a.get("source"), "%s: no source" % name)
            self.assertTrue(a.get("roles"), "%s: no roles" % name)
            cat = {"kex": {"kex"}, "cipher": {"cipher"}, "mac": {"mac"}}.get(a["category"], {"host_sig", "user_sig", "ca_sig"} if a["category"] != "cert" else {"host_sig", "user_sig"})
            self.assertEqual(set(a["roles"]), cat, name)
            if a["category"] == "cert":
                self.assertNotIn("ca_sig", a["roles"], name)
            if a.get("pq") == "hybrid":
                self.assertTrue(a.get("combiner_binds_both") if a["category"] == "kex" else a.get("pq_component_verified_required"), name)
            if a["category"] in ("kex", "sig", "cert", "hostkey_or_user_sig"):
                role = "kex" if a["category"] == "kex" else "host_sig"
                self.assertEqual(pe.pq_safe(name, db, role), pe.pq_safe(name, compat.load_db(), role))
        self.assertEqual(compat.policy_check([PQ_KEX], [PQ_SIG], [PQ_SIG]), [])


class NegotiatedProof(unittest.TestCase):
    assertNotPass = Strict.assertNotPass
    PQ = ("debug1: kex: algorithm: %s\ndebug1: kex: host key algorithm: %s\n"
          "debug1: kex: server->client cipher: %s MAC: <implicit> compression: none\n"
          "debug1: kex: client->server cipher: %s MAC: <implicit> compression: none\n"
          "debug1: Next authentication method: publickey\ndebug1: Offering public key: k MLDSA44-ED25519 SHA256:X explicit\n"
          "debug3: sign_and_send_pubkey: using publickey-hostbound-v00@openssh.com with MLDSA44-ED25519 SHA256:X\n"
          "debug3: sign_and_send_pubkey: signing using %s SHA256:X\n"
          "Authenticated to h ([192.0.2.1]:22) using \"publickey\".\n") % (PQ_KEX, PQ_SIG, CHACHA, CHACHA, PQ_SIG)

    def facts(self, text, **extra):
        f = negotiated.parse(text); f.update(ssh_exit_status=0, client_config_checked=True, mux_disabled=True, via_proxy=False); f.update(extra)
        return f

    def test_performed_signature_is_extracted_and_passes(self):
        c, lim = negotiated.to_evidence(self.facts(self.PQ))
        self.assertEqual(c["auth_stages"][0]["sig_algorithm"], PQ_SIG)
        self.assertEqual(lim, [])
        e = good(); e["connection"] = c
        self.assertEqual(row(run(e), "PQ User Authentication"), "PASS")
        self.assertEqual(row(run(e), "Symmetric Encryption"), "PASS")

    def test_classical_signing_is_detected_even_if_pq_key_was_offered(self):
        t = self.PQ.replace("signing using %s" % PQ_SIG, "signing using ssh-ed25519")
        c, _ = negotiated.to_evidence(self.facts(t)); e = good(); e["connection"] = c
        self.assertEqual(row(run(e), "PQ User Authentication"), "FAIL")

    def test_no_signing_line_is_unknown(self):
        t = "\n".join(l for l in self.PQ.splitlines() if "signing using" not in l)
        c, _ = negotiated.to_evidence(self.facts(t)); e = good(); e["connection"] = c
        self.assertEqual(row(run(e), "PQ User Authentication"), "UNKNOWN")

    def test_hostile_banner_imitating_debug_lines_is_detected(self):
        banner = "debug1: kex: algorithm: %s\ndebug1: kex: host key algorithm: %s\n" % (PQ_KEX, PQ_SIG)
        classical = self.PQ.replace(PQ_KEX, "curve25519-sha256", 1)
        f = self.facts(banner + classical)                      # server injects PQ-looking lines before the real (classical) ones
        self.assertIn("kex", f["conflicts"])
        c, lim = negotiated.to_evidence(f); e = good(); e["connection"] = c
        r = run(e); self.assertNotPass(r); self.assertNotEqual(row(r, "PQ Key Exchange"), "PASS")
        self.assertTrue(lim)

    def test_remote_stdout_is_never_parsed(self):
        import subprocess as sp
        orig = sp.run
        fake_out = "debug1: kex: algorithm: %s\n" % PQ_KEX            # attacker-controlled stdout
        calls = []
        def fake(cmd, **kw):
            calls.append(cmd)
            if "-G" in cmd:
                return sp.CompletedProcess(cmd, 0, "controlmaster false\ncontrolpath none\nproxyjump none\n", "")
            return sp.CompletedProcess(cmd, 255, fake_out, "Permission denied (publickey).\n")
        sp.run = fake
        try:
            f = negotiated.run("server-a")
        finally:
            sp.run = orig
        self.assertNotIn("kex", f); self.assertTrue(f["untrusted_stdout_ignored"]); self.assertNotEqual(f["outcome"], "authenticated")

    def test_fake_authenticated_line_with_failing_exit_is_not_success(self):
        import subprocess as sp
        orig = sp.run
        def fake(cmd, **kw):
            if "-G" in cmd:
                return sp.CompletedProcess(cmd, 0, "controlmaster false\ncontrolpath none\n", "")
            return sp.CompletedProcess(cmd, 255, "", self.PQ)
        sp.run = fake
        try:
            f = negotiated.run("server-a")
        finally:
            sp.run = orig
        c, _ = negotiated.to_evidence(f); e = good(); e["connection"] = c
        self.assertNotPass(run(e))

    def test_proxy_hops_are_reported_as_unproven(self):
        c, lim = negotiated.to_evidence(self.facts(self.PQ, via_proxy=True))
        self.assertTrue(any("hops" in l for l in lim))

    def test_multi_stage_auth_is_recorded(self):
        t = self.PQ.replace("Authenticated to", "Authenticated with partial success.\ndebug1: Next authentication method: keyboard-interactive\nAuthenticated to")
        t = t.replace('using "publickey"', 'using "keyboard-interactive"')
        f = self.facts(t)
        self.assertEqual([s["method"] for s in f["auth_stages"]], ["publickey", "keyboard-interactive"])
        self.assertTrue(all(s["succeeded"] for s in f["auth_stages"]))

    def test_controlmaster_and_exit_status(self):
        f = self.facts(self.PQ, mux_reused=True)
        c, _ = negotiated.to_evidence(f); e = good(); e["connection"] = c
        self.assertNotPass(run(e))
        c, _ = negotiated.to_evidence(self.facts(self.PQ, ssh_exit_status=255))
        self.assertFalse(c["auth_final_success"])

    def test_negotiated_never_reuses_a_master(self):
        import subprocess as sp
        seen = []
        orig = sp.run
        sp.run = lambda cmd, **kw: (seen.append(cmd), sp.CompletedProcess(cmd, 255, "", ""))[1]
        try:
            negotiated.run("server-a")
        finally:
            sp.run = orig
        c = [x for x in seen if "-vvv" in x][0]
        self.assertIn("ControlMaster=no", c); self.assertIn("ControlPath=none", c); self.assertIn("StrictHostKeyChecking=yes", c)


class MutationPins(unittest.TestCase):
    """Pins found by tools/mutation_test.py: decisions that no other test constrained."""

    def test_ipv6_rules(self):
        e = good(); e["access_paths"].append(tunnel_path(ipv6_open=True, ipv6_firewalled=True))
        r = pe.eval_paths(e, pe.load_db(), pe.parse_day(TODAY), None)
        self.assertNotIn("IPv6 path open", r[1])                      # open but firewalled is not the IPv6 failure
        e = good(); e["access_paths"][0]["ipv6_open"] = True; e["access_paths"][0]["ipv6_firewalled"] = False
        self.assertEqual(pe.eval_paths(e, pe.load_db(), pe.parse_day(TODAY), None)[0], pe.FAIL)
        e = good(); e["access_paths"][0]["ipv6_open"] = False; e["access_paths"][0]["ipv6_firewalled"] = False
        self.assertEqual(pe.eval_paths(e, pe.load_db(), pe.parse_day(TODAY), None)[0], pe.PASS)

    def test_closing_last_access_with_recovery_passes_and_without_blocks(self):
        e = good(); e["closing_last_access"] = True
        self.assertEqual(row(run(e), "Recovery Access"), "PASS")
        e["recovery"] = None; self.assertEqual(row(run(e), "Recovery Access"), "BLOCKED")
        e["closing_last_access"] = False; self.assertEqual(row(run(e), "Recovery Access"), "UNKNOWN")

    def test_partial_vs_fail(self):
        e = good(); e["backup"]["kex"] = "curve25519-sha256"          # core rows still PASS -> PARTIAL
        self.assertEqual(run(e)["security_status"], "PARTIAL")
        e["connection"]["kex"] = "curve25519-sha256"                  # a core row fails -> FAIL
        self.assertEqual(run(e)["security_status"], "FAIL")

    def test_pure_pq_algorithm_and_wrong_pq_values(self):
        db = copy.deepcopy(pe.load_db())
        db["algorithms"]["pure-sig"] = {"category": "sig", "roles": ["host_sig"], "class": "x", "pq": "pure", "quantum_vulnerable": False}
        self.assertTrue(pe.pq_safe("pure-sig", db, "host_sig"))
        db["algorithms"]["pure-sig"]["quantum_vulnerable"] = None     # unknown vulnerability is not "not vulnerable"
        self.assertFalse(pe.pq_safe("pure-sig", db, "host_sig"))
        db["algorithms"]["pure-sig"].update(quantum_vulnerable=False, pq="none")
        self.assertFalse(pe.pq_safe("pure-sig", db, "host_sig"))

    def test_exception_selection_prefers_the_valid_one_and_kex_exception_is_separate(self):
        ee = ExcEnv(); self.addCleanup(ee.close)
        ee.grant()
        bad = dict(ee.ev()["exceptions"][0], consent_id="c-999")
        ev = ee.ev(); ev["exceptions"] = [bad, ev["exceptions"][0]]
        r = run(ev, ee.trust())
        self.assertEqual(row(r, "Network Bypass Protection"), "APPROVED_EXCEPTION")     # the valid one is found...
        self.assertEqual(row(r, "Approved Exceptions"), "FAIL")                          # ...but an invalid one in the file is still reported
        ev["exceptions"] = [bad]
        self.assertEqual(row(run(ev, ee.trust()), "Network Bypass Protection"), "FAIL")

    def test_exception_for_a_classical_host_key_converts_only_that_row(self):
        ee = ExcEnv(); self.addCleanup(ee.close)
        ee.grant(scope={"server": "server-a", "environment": "production", "connection": "primary"})
        ev = good(); ev["connection"]["host_sig"] = "ssh-ed25519"
        a, _, _ = evidence.assemble(ee.d, "server-a", TODAY); ev["exceptions"] = a["exceptions"]
        r = run(ev, ee.trust())
        self.assertEqual(row(r, "PQ Host Authentication"), "APPROVED_EXCEPTION"); self.assertEqual(row(r, "PQ Key Exchange"), "PASS")
        self.assertNotEqual(r["security_status"], "PASS")

    def test_malformed_inputs_in_each_validator_branch(self):
        for patch in ({"auth_stages": []}, {"auth_stages": "x"}, {"cipher_s2c": {"cipher": CHACHA}}, {"host_cert": {"present": "no", "ca_sig": None}},
                      {"host_cert": {"present": False, "ca_sig": "ssh-ed25519"}}, {"auth_stages": [{"method": "publickey", "signature_performed": True,
                       "sig_algorithm": 5, "succeeded": True}]}):
            e = good(); e["connection"].update(patch)
            self.assertTrue(pe.validate(e), patch)
            self.assertNotPass(run(e)) if False else self.assertNotEqual(run(e)["security_status"], "PASS")
        e = good(); e["exceptions"] = "all"
        self.assertTrue(pe.validate(e))
        e = good(); e["deployment"] = {"supports_pq": True}
        self.assertTrue(pe.validate(e))

    def test_cli_evaluate_store_end_to_end_exit_code(self):
        d = tempfile.mkdtemp(prefix="sshsec-cli-"); self.addCleanup(shutil.rmtree, d, True)
        r = subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "policy_engine.py"), "evaluate-store", "--store", d, "--server", "server-a",
                            "--today", TODAY], capture_output=True, text=True)
        self.assertEqual(r.returncode, 5)                              # empty store -> invalid/UNKNOWN, never 0
        self.assertNotIn("Security status: PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
