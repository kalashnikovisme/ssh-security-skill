"""3.0.0 enforcement: effects instead of labels, per-violation exceptions, evidence bound to the machine, freshness, ledger anchor,
tested rollback, plan epochs. Every test here is a NEGATIVE scenario that used to produce a false PASS / allowance in 2.1.0."""
import json
import os
import tempfile
import shutil
import subprocess
import sys
import threading
import unittest

import helpers
import advisory
import evidence
import exceptions
import inventory
import operations
import policy_engine as pe
import workflow_gate
import state_store  # noqa: F401
from test_workflow_and_trust import Base, TODAY, PLAN

PQ_CFG = """Port 2222
ListenAddress 127.0.0.1
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
CASignatureAlgorithms ssh-mldsa44-ed25519
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
PermitTunnel no
HostbasedAuthentication no
AllowUsers deploy
"""
MEAS = ("no_public_exposure", "internal_bind_only", "least_privilege_user", "forwarding_disabled")


class V3(Base):
    def setUp(self):
        super().setUp()
        with open(self.cfg, "w") as f:
            f.write(PQ_CFG)
        self.instance = evidence.instance_id(self.cfg)
        self.consent("attestation", {"name": "environment", "server": "server-a", "value": "production"})
        self.rollback_tested()
        self.bak = os.path.join(self.d, "bak")

    # ---------------------------------------------------------------- helpers
    def candidate(self, text):
        p = os.path.join(self.d, "candidate")
        with open(p, "w") as f:
            f.write(text)
        return p

    def apply_cmd(self, cand):
        return "python3 %s apply --target %s --candidate %s --backup-dir %s --validate-cmd 'sshd -t -f {file}' --reload-cmd 'systemctl reload sshd' --confirm-file %s" % (
            os.path.join(helpers.SCRIPTS, "rollback_guard.py"), self.cfg, cand, self.bak, os.path.join(self.d, "confirm"))

    def approve_cmd(self, stage, cmd, service="sshd"):
        files = operations.input_files(cmd)
        return self.approve(stage, cmd, service=service, instance=self.instance, input_files_hash=evidence.current_inputs_hash({"files": files}) if files else None)

    def live(self, exposure="loopback", port=2222):
        """Evidence about THIS instance and its real listener (so exposure is judged from the live table)."""
        evidence.record(self.d, "server-a", "server.config", "t", {"instance": self.instance},
                        {"ports": [str(port)], "listen": ["127.0.0.1:%d" % port], "offered": {"kex": ["mlkem768x25519-sha256"], "host_sig": ["ssh-mldsa44-ed25519"],
                                                                                             "user_sig": ["ssh-mldsa44-ed25519"]},
                         "effective_config": {"include_match_resolved": True, "insecure": []}}, "OK", inputs={"files": [self.cfg]})
        host = {"loopback": "127.0.0.1", "internal": "10.0.0.5", "public": "203.0.113.7"}[exposure]
        evidence.record(self.d, "server-a", "paths.listening", "t", {}, {"listeners": [{"host": host, "port": port, "exposure": exposure, "is_ssh": True, "banner": True,
                                                                                          "classical_kex_accepted": False}]}, "OK", inputs={"files": [self.cfg]})

    def exception(self, grants, exposure="loopback", service="sshd", measures=MEAS, **over):
        exc = {"algorithm": "ssh-ed25519", "scope": {"server": "server-a", "environment": "production", "connection": "legacy"}, "service": service,
               "access_path": "inner", "operations": ["migrate"], "reason": "legacy client", "risk_assessment": "classical key", "expires": "2026-12-30",
               "approved_on": TODAY, "removal_plan": "replace client", "instance": self.instance, "plan_record": self.plan_id, "exposure": exposure, "grants": grants}
        exc.update(over)
        self.consent("exception", {"digest": evidence.Trust.exception_digest(exc), "exception": exc, "public_exposure": False}, expires_on="2026-12-30")
        for m in measures:
            self.measure(m)
        self.consent("measure_attestation", {"measure": "monitoring", "server": "server-a"}, expires_on="2026-12-30")
        return exc

    def measure(self, m, status="OK"):
        return evidence.record(self.d, "server-a", "measure.%s" % m, "t", {}, {"holds": status == "OK"}, status, inputs={"files": [self.cfg]})

    def run_gate(self, cmd, stage="upgrade"):
        self.approve_cmd(stage, cmd)
        return workflow_gate.check(cmd, self.d, self.state, "server-a", TODAY)

    # ---------------------------------------------------------------- 1, 2: effects, not labels
    def test_01_transitional_operation_that_opens_a_public_port_is_blocked(self):
        self.live()
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("ListenAddress 127.0.0.1", "ListenAddress 0.0.0.0"))))
        self.assertEqual(c[0], 20); self.assertIn("NOT COVERED", c[2][0]); self.assertIn("open_listener", c[2][0])

    def test_02_operation_named_upgrade_that_weakens_protection_is_blocked(self):
        self.live()
        for weaker in (PQ_CFG.replace("PasswordAuthentication no", "PasswordAuthentication yes"),
                       PQ_CFG.replace("KexAlgorithms mlkem768x25519-sha256", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"),
                       PQ_CFG.replace("AllowTcpForwarding no", "AllowTcpForwarding yes"),
                       PQ_CFG.replace("AllowUsers deploy\n", ""),                              # least privilege lost
                       PQ_CFG.replace("KexAlgorithms mlkem768x25519-sha256\n", ""),             # restriction removed: OpenSSH defaults include classical KEX
                       PQ_CFG.replace("PermitRootLogin no", "PermitRootLogin yes")):
            c = self.run_gate(self.apply_cmd(self.candidate(weaker)))
            self.assertEqual(c[0], 20, weaker)

    def test_01b_a_pq_only_improvement_is_allowed_after_tested_rollback_and_gates(self):
        self.live()
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("Port 2222", "Port 2223"))))
        self.assertEqual(c[:2], (0, "transitional"), c)

    def test_transitional_label_does_not_allow_an_unknown_command(self):
        for cmd in ("kamal deploy", "sh -c 'echo hi'", "systemctl enable foo", "python3 migrate.py"):
            self.approve("upgrade", cmd)
            c = workflow_gate.check(cmd, self.d, self.state, "server-a", TODAY)
            self.assertIn(c[0], (20, 10), cmd); self.assertNotEqual(c[0], 0, cmd)

    def test_changed_candidate_after_approval_voids_it(self):
        self.live()
        cand = self.candidate(PQ_CFG.replace("Port 2222", "Port 2223")); cmd = self.apply_cmd(cand)
        self.approve_cmd("upgrade", cmd)
        self.candidate(PQ_CFG.replace("PasswordAuthentication no", "PasswordAuthentication yes"))     # TOCTOU: swapped after the user approved
        self.assertEqual(workflow_gate.check(cmd, self.d, self.state, "server-a", TODAY)[0], 10)

    def test_include_that_cannot_be_read_makes_the_effect_unknown(self):
        self.live()
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG + "Include /nonexistent/dir/file.conf\n")))
        self.assertEqual(c[0], 20); self.assertIn("cannot be determined", c[2][0])

    # ---------------------------------------------------------------- 3, 4, 5, 22: exceptions are per violation
    LISTENER = {"kind": "open_listener", "interface": "127.0.0.1", "port": 2222}

    def weak_user_sig(self, algorithm="ssh-ed25519"):
        return {"kind": "enable_algorithm", "purpose": "user_sig", "algorithm": algorithm}

    def grants(self, *g):
        return list(g) + [self.LISTENER]            # a classical-capable listener is itself a violation that must be named

    def apply_with(self, extra, stage="vulnerable"):
        return self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519", extra))), stage)

    def test_exception_covers_exactly_what_it_names(self):
        self.live(); self.exception(self.grants(self.weak_user_sig()))
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        self.assertEqual(c[:2], (0, "vulnerable"), c)

    def test_03_permission_for_one_algorithm_does_not_cover_another(self):
        self.live(); self.exception(self.grants(self.weak_user_sig("ssh-ed25519")))
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512")
        self.assertEqual(c[0], 20); self.assertIn("rsa-sha2-512", c[2][0])

    def test_04_user_signature_exception_does_not_allow_host_signature(self):
        self.live(); self.exception(self.grants(self.weak_user_sig("ssh-ed25519")))
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("HostKeyAlgorithms ssh-mldsa44-ed25519", "HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519"))), "vulnerable")
        self.assertEqual(c[0], 20); self.assertIn("host_sig", c[2][0])

    def test_05_exception_for_one_port_does_not_allow_another(self):
        self.live(); self.exception([{"kind": "open_listener", "interface": "203.0.113.9", "port": 2300}], exposure="public")
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("ListenAddress 127.0.0.1", "ListenAddress 203.0.113.9"))), "vulnerable")
        self.assertEqual(c[0], 20); self.assertIn("2222", c[2][0])

    def test_one_violation_covered_one_not_is_still_blocked(self):
        self.live(); self.exception(self.grants(self.weak_user_sig()))
        weak = PQ_CFG.replace("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519", "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519").replace("PasswordAuthentication no", "PasswordAuthentication yes")
        c = self.run_gate(self.apply_cmd(self.candidate(weak)), "vulnerable")
        self.assertEqual(c[0], 20); self.assertIn("PasswordAuthentication".lower(), c[2][0].lower())

    def test_any_unrelated_valid_exception_does_not_permit_a_vulnerable_operation(self):
        self.live(); self.exception(self.grants({"kind": "enable_forwarding", "setting": "x11forwarding", "value": "yes"}))
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        self.assertEqual(c[0], 20)

    def test_22_confirmation_for_another_service_on_the_same_server_does_not_apply(self):
        self.live(); self.exception(self.grants(self.weak_user_sig()), service="legacy-inner-sshd")
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")      # the approved operation is for service 'sshd'
        self.assertEqual(c[0], 20); self.assertIn("another service", " ".join(c[2]))

    def test_exception_for_another_instance_or_older_plan_does_not_apply(self):
        self.live(); self.exception(self.grants(self.weak_user_sig()), instance="cfg:other")
        self.assertEqual(self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")[0], 20)
        self.set_plan("c" * 64); self.confirm_gates()
        self.rollback_tested()
        self.live(); self.exception(self.grants(self.weak_user_sig()), plan_record="d-0")
        self.assertEqual(self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")[0], 20)

    def test_21_one_compensating_measure_stops_holding_exception_gives_no_permission(self):
        self.live(); self.exception(self.grants(self.weak_user_sig()))
        self.assertEqual(self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")[0], 0)
        self.measure("forwarding_disabled", "FAILED")                       # newest record says it no longer holds
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        self.assertEqual(c[0], 20); self.assertIn("forwarding_disabled", " ".join(c[2]))

    def test_live_public_exposure_beats_the_exposure_written_in_the_exception(self):
        self.live("public"); self.exception(self.grants(self.weak_user_sig()), exposure="loopback")
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        self.assertEqual(c[0], 20); self.assertIn("live listeners are public", " ".join(c[2]))
        self.live("public"); self.exception(self.grants(self.weak_user_sig()), exposure="public")
        c = self.apply_with("PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        self.assertEqual(c[0], 20)                                           # no separate public-exposure consent

    def test_wildcard_grants_never_match(self):
        for g in ({"kind": "enable_algorithm", "purpose": "user_sig", "algorithm": "*"}, {"kind": "enable_algorithm", "purpose": "user_sig"},
                  {"kind": "enable_algorithm", "algorithm": "ssh-ed25519"}):
            self.assertFalse(exceptions.grant_matches(g, self.weak_user_sig()), g)

    # ---------------------------------------------------------------- 6, 7, 8, 20: evidence belongs to one machine / instance / certificate
    def test_06_local_evidence_cannot_be_attributed_to_a_remote_server(self):
        evidence.record(self.d, "server-b", "client.config", "t", {}, {"client_offered": {"kex": ["mlkem768x25519-sha256"]}}, "OK", inputs={"files": [self.cfg]})
        ev, _, _ = evidence.assemble(self.d, "server-b", TODAY)
        self.assertNotIn("client_offered", ev); self.assertFalse(ev["evidence_notes"]["node_bound"])
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertNotIn("client_offered", ev)                               # and it is not server-a's either: scope.server differs

    def test_06b_two_aliases_bound_to_one_machine_are_both_rejected(self):
        self.consent("node_binding", {"server": "server-b", "node": evidence.node_id(self.d)})
        self.assertFalse(evidence.Trust(self.d, TODAY).node_bound("server-a", evidence.node_id(self.d)))

    def test_06c_evidence_from_another_machine_id_is_rejected(self):
        b = evidence.record(self.d, "server-a", "client.config", "t", {}, {"client_offered": {"kex": ["x"]}}, "OK", inputs={"files": [self.cfg]})
        lines = open(os.path.join(self.d, "evidence.jsonl")).read()
        self.assertIn(b["scope"]["node"], lines)
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY); self.assertIn("client_offered", ev)
        orig = evidence.machine_id
        evidence.machine_id = lambda: "another-machine"
        try:
            ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        finally:
            evidence.machine_id = orig
        self.assertNotIn("client_offered", ev)                               # the same store moved to a different machine proves nothing

    def listeners(self, items, instances=()):
        evidence.record(self.d, "server-a", "paths.listening", "t", {}, {"listeners": items}, "OK", inputs={"files": [self.cfg]})
        for inst, ports, offered in instances:
            evidence.record(self.d, "server-a", "server.config", "t", {"instance": inst},
                            {"ports": [str(p) for p in ports], "listen": ["0.0.0.0:%d" % ports[0]], "offered": offered,
                             "effective_config": {"include_match_resolved": True, "insecure": []}}, "OK", inputs={"files": [self.cfg]})

    PQ = {"kex": ["mlkem768x25519-sha256"], "host_sig": ["ssh-mldsa44-ed25519"], "user_sig": ["ssh-mldsa44-ed25519"]}
    CL = {"kex": ["curve25519-sha256"], "host_sig": ["ssh-ed25519"], "user_sig": ["ssh-ed25519"]}

    def test_07_evidence_of_the_protected_sshd_is_not_used_for_another_instance(self):
        self.listeners([{"host": "0.0.0.0", "port": 22, "exposure": "public", "is_ssh": True, "classical_kex_accepted": None},
                        {"host": "127.0.0.1", "port": 2222, "exposure": "loopback", "is_ssh": True, "classical_kex_accepted": False}],
                       [("cfg:new", [2222], self.PQ)])
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        by = {p["name"]: p for p in ev["access_paths"]}
        self.assertIs(by["listener-127_0_0_1-2222"]["classical"], False)
        self.assertIsNone(by["listener-0_0_0_0-22"]["classical"])           # nothing is known about the listener on :22: never inherited
        r = pe.evaluate(dict(ev), TODAY, trusted=True, ledger=None)
        self.assertNotEqual(r["security_status"], pe.PASS)

    def test_07b_two_instances_are_both_considered_and_the_classical_one_shows(self):
        self.listeners([], [("cfg:new", [2222], self.PQ), ("cfg:old", [22], self.CL)])
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertIn("curve25519-sha256", ev["offered"]["kex"]); self.assertIn("ssh-ed25519", ev["offered"]["host_sig"])
        self.assertEqual([r for r in pe.evaluate(dict(ev, connection=None), TODAY, trusted=True)["matrix"] if r[0] == "PQ Key Exchange"][0][3] != pe.PASS, True)

    def test_08_an_extra_classical_sshd_on_an_unexpected_port_fails(self):
        self.listeners([{"host": "127.0.0.1", "port": 2222, "exposure": "loopback", "is_ssh": True, "classical_kex_accepted": False},
                        {"host": "0.0.0.0", "port": 48122, "exposure": "public", "is_ssh": True, "classical_kex_accepted": True}],
                       [("cfg:new", [2222], self.PQ)])
        self.consent("attestation", {"name": "firewall_ipv4_verified", "server": "server-a"}); self.consent("attestation", {"name": "firewall_ipv6_verified", "server": "server-a"})
        self.consent("attestation", {"name": "other_paths_confirmed", "server": "server-a"})
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        st, why = pe.eval_paths(ev, pe.load_db(), pe.parse_day(TODAY), None)
        self.assertEqual(st, pe.FAIL, why); self.assertIn("48122", why)

    def test_20_certificate_evidence_for_another_certificate_is_not_used(self):
        conn = {"kex": "mlkem768x25519-sha256", "host_sig": "ssh-mldsa44-ed25519-cert", "host_cert": {"present": True, "ca_sig": None, "cert_id": "aaaa"},
                "user_cert": {"present": False, "ca_sig": None}, "outcome": "authenticated", "auth_final_success": True, "auth_stages": []}
        evidence.record(self.d, "server-a", "connection.primary", "t", {}, conn, "OK", transport="primary", inputs={"files": [self.cfg]})
        evidence.record(self.d, "server-a", "cert.host.ca_sig", "t", {}, {"ca_sig": "ssh-mldsa44-ed25519", "cert_id": "bbbb"}, "OK", inputs={"files": [self.cfg]})
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertIsNone(ev["connection"]["host_cert"]["ca_sig"])
        evidence.record(self.d, "server-a", "cert.host.ca_sig", "t", {}, {"ca_sig": "ssh-mldsa44-ed25519", "cert_id": "aaaa"}, "OK", inputs={"files": [self.cfg]})
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertEqual(ev["connection"]["host_cert"]["ca_sig"], "ssh-mldsa44-ed25519")

    # ---------------------------------------------------------------- 9, 10: freshness and ledger integrity
    def test_09_configuration_changed_after_collection_is_unknown_or_blocked(self):
        self.live()
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY); self.assertIn("offered", ev)
        with open(self.cfg, "a") as f:
            f.write("# a change after the audit\n")
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertNotIn("offered", ev); self.assertIn("server.config", ev["evidence_notes"]["stale"])
        c = self.run_gate("systemctl reload sshd")
        self.assertNotEqual(c[0], 0)

    def test_reload_is_allowed_only_while_the_on_disk_config_equals_the_audited_one(self):
        self.live()
        c = self.run_gate("systemctl reload sshd")
        self.assertEqual(c[0], 0, c)
        with open(self.cfg, "a") as f:
            f.write("PasswordAuthentication yes\n")
        self.assertEqual(workflow_gate.check("systemctl reload sshd", self.d, self.state, "server-a", TODAY)[0], 10)

    def test_future_dated_evidence_is_not_used(self):
        b = evidence.record(self.d, "server-a", "client.config", "t", {}, {"client_offered": {"kex": ["x"]}}, "OK", inputs={"files": [self.cfg]})
        self.assertTrue(evidence.usable(b))
        future = dict(b, executed_at="2099-01-01T00:00:00Z", expires_at="2099-02-01T00:00:00Z")
        self.assertFalse(evidence.usable(future))

    def test_10_restoring_the_store_from_an_old_copy_is_detected(self):
        evidence.record(self.d, "server-a", "a", "t", {}, {}, "OK")
        snap = os.path.join(self.d, "snap"); os.makedirs(snap)
        for n in ("evidence.jsonl", "consents.jsonl"):
            shutil.copy(os.path.join(self.d, n), snap)
        evidence.record(self.d, "server-a", "b", "t", {}, {}, "OK"); self.consent("attestation", {"name": "x", "server": "server-a"})
        for n in ("evidence.jsonl", "consents.jsonl"):
            shutil.copy(os.path.join(snap, n), os.path.join(self.d, n))     # rollback of the store to an older, internally consistent state
        self.assertIn("older copy", evidence.Ledger(self.d, "evidence").read()[1])
        self.assertIn("older copy", evidence.Ledger(self.d, "consents").read()[1])
        self.assertFalse(evidence.Trust(self.d, TODAY).ok)

    def test_deleting_the_ledger_or_replacing_history_is_detected(self):
        os.unlink(os.path.join(self.d, "evidence.jsonl"))
        self.assertIn("missing", evidence.Ledger(self.d, "evidence").read()[1])

    def test_concurrent_appends_keep_one_valid_chain(self):
        def w(i):
            for j in range(10):
                evidence.record(self.d, "server-a", "c%d" % i, "t", {}, {"j": j}, "OK")
        base = len(evidence.Ledger(self.d, "evidence").read()[0])
        ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
        [t.start() for t in ts]; [t.join() for t in ts]
        ents, err = evidence.Ledger(self.d, "evidence").read()
        self.assertIsNone(err); self.assertEqual(len(ents), base + 40)
        self.assertEqual(len({e["body"]["id"] for e in ents}), len(ents))

    def test_concurrent_processes_keep_one_valid_chain(self):
        code = "import sys; sys.path.insert(0, %r); import evidence\nfor j in range(15): evidence.record(%r, 'server-a', 'p', 't', {}, {'j': j}, 'OK')" % (helpers.SCRIPTS, self.d)
        env = dict(os.environ)
        ps = [subprocess.Popen([sys.executable, "-c", code], env=env) for _ in range(4)]
        [p.wait() for p in ps]
        ents, err = evidence.Ledger(self.d, "evidence").read()
        self.assertIsNone(err); self.assertGreaterEqual(len(ents), 60)

    def test_torn_final_write_is_ignored_and_recovered(self):
        evidence.record(self.d, "server-a", "a", "t", {}, {}, "OK")
        n = len(evidence.Ledger(self.d, "evidence").read()[0])
        with open(os.path.join(self.d, "evidence.jsonl"), "a") as f:
            f.write('{"seq": %d, "prev": "x", "bo' % n)                    # crash in the middle of a write
        ents, err = evidence.Ledger(self.d, "evidence").read()
        self.assertIsNone(err); self.assertEqual(len(ents), n)             # the torn tail is not trusted
        evidence.record(self.d, "server-a", "b", "t", {}, {}, "OK")        # the next append removes it
        ents, err = evidence.Ledger(self.d, "evidence").read()
        self.assertIsNone(err); self.assertEqual(len(ents), n + 1)

    # ---------------------------------------------------------------- 11, 12: software
    DB = {"coverage": "complete", "checked_on": TODAY, "entries": [
        {"id": "T-1", "affects_server": True, "affects_client": False, "introduced": "9.0", "fixed_upstream": "99.0", "distro_fixed": {"arch": "99.0-1"}}]}

    def test_11_client_is_current_but_server_is_vulnerable(self):
        c = advisory.component_status("client", "10.6", "upstream", None, TODAY, self.DB)
        s = advisory.component_status("server", "10.6", "upstream", None, TODAY, self.DB)
        self.assertEqual((c[0], s[0]), ("patched", "vulnerable"))

    def test_12_version_above_the_policy_minimum_with_an_unfixed_cve_fails(self):
        st, why = advisory.component_status("server", "10.6", "upstream", None, TODAY, self.DB)
        self.assertEqual(st, "vulnerable"); self.assertIn("T-1", why[0])
        self.assertEqual(advisory.component_status("server", "10.6", "distro", "10.6p1-1", TODAY, self.DB, os_id="arch")[0], "vulnerable")

    def test_software_is_unknown_without_complete_recent_advisory_data(self):
        self.assertEqual(advisory.component_status("server", "10.6", "upstream", None, TODAY, {"coverage": "none", "checked_on": TODAY, "entries": []})[0], "unknown")
        self.assertEqual(advisory.component_status("server", "10.6", "upstream", None, "2027-03-01", {"coverage": "complete", "checked_on": TODAY, "entries": []})[0], "unknown")
        self.assertEqual(advisory.component_status("server", "10.6", None, None, TODAY, {"coverage": "complete", "checked_on": TODAY, "entries": []})[0], "unknown")
        self.assertEqual(advisory.component_status("server", "10.6", "upstream", None, TODAY, {"coverage": "complete", "checked_on": TODAY, "entries": []})[0], "patched")

    def test_collect_software_judges_client_and_each_server_separately(self):
        orig = (inventory.ssh_listeners, inventory.process_state, inventory.owner_package, advisory.load_advisories)
        inventory.ssh_listeners = lambda do_probe=True: ([{"host": "127.0.0.1", "port": 2222, "is_ssh": True, "version": "10.6", "pid": 1, "exposure": "loopback"}], None)
        inventory.process_state = lambda pid: ("/usr/bin/sshd-x", False)
        inventory.owner_package = lambda p: (None, None)
        advisory.load_advisories = lambda path=None: dict(self.DB, checked_on=evidence.now().strftime("%Y-%m-%d"))
        try:
            b = evidence.collect_software(self.d, "server-a")
        finally:
            inventory.ssh_listeners, inventory.process_state, inventory.owner_package, advisory.load_advisories = orig
        self.assertIsNone(b["result"]["version_ok"])        # origin of the client/server binaries is not proven here -> UNKNOWN, not PASS

    # ---------------------------------------------------------------- 13, 14, 17, 18, 19: rollback, gates, approvals, fallback
    def test_13_rollback_that_is_only_declared_is_not_enough(self):
        self.live()
        cmd = self.apply_cmd(self.candidate(PQ_CFG.replace("Port 2222", "Port 2223")))
        os.unlink(os.path.join(self.d, "evidence.jsonl")) if False else None
        ledger_free = self._store_without_rollback()
        self.approve_cmd("upgrade", cmd)
        c = workflow_gate.check(cmd, ledger_free, self.state, "server-a", TODAY)
        self.assertEqual(c[0], 10)

    def _store_without_rollback(self):
        """A second store identical to this one but without any rollback.tested record."""
        d2 = self.d + "-norb"; self.addCleanup(shutil.rmtree, d2, True)
        os.makedirs(d2)
        for k, v in (("node_binding", {"server": "server-a", "node": evidence.node_id(d2)}),):
            evidence.Ledger(d2, "consents").append({"kind": k, "granted_on": TODAY, "expires_on": "2026-12-10", "payload": v})
        pid = evidence.record(d2, "server-a", "plan.set", "t", {}, {"plan_hash": self.plan_hash}, "OK", ttl=86400)["id"]
        L = evidence.Ledger(d2, "consents")
        for g in ("independent_access_verified", "existing_session_preserved", "rollback_plan_prepared"):
            L.append({"kind": "gate", "granted_on": TODAY, "expires_on": "2026-12-10", "payload": {"name": g, "server": "server-a", "plan_record": pid}})
        cmd = self.apply_cmd(os.path.join(self.d, "candidate"))
        L.append({"kind": "operation", "granted_on": TODAY, "expires_on": "2026-12-10",
                  "payload": {"server": "server-a", "stage": "upgrade", "plan_hash": self.plan_hash, "plan_record": pid, "command": cmd, "service": "sshd",
                              "instance": self.instance, "input_files_hash": evidence.current_inputs_hash({"files": operations.input_files(cmd)})}})
        return d2

    def test_13b_failed_rollback_rehearsal_does_not_count(self):
        self.live()
        self.rollback_tested("FAILED")
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("Port 2222", "Port 2223"))))
        self.assertEqual(c[0], 10); self.assertIn("not TESTED", " ".join(c[2]))

    def test_13c_rollback_guard_verify_rehearses_and_ties_the_record_to_the_target(self):
        os.makedirs(self.bak)
        rg = os.path.join(helpers.SCRIPTS, "rollback_guard.py")
        r = subprocess.run([sys.executable, rg, "verify", "--target", self.cfg, "--backup-dir", self.bak, "--store", self.d, "--server", "server-a"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stdout)                         # no backup yet -> FAILED, nothing proven
        subprocess.run([sys.executable, rg, "prepare", "--target", self.cfg, "--backup-dir", self.bak, "--execute"], check=True, capture_output=True)
        r = subprocess.run([sys.executable, rg, "verify", "--target", self.cfg, "--backup-dir", self.bak, "--store", self.d, "--server", "server-a"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        tr = evidence.Trust(self.d, TODAY)
        rb = workflow_gate._verified(tr, "server-a", "rollback.tested", None, evidence.node_id(self.d)); self.assertIsNotNone(rb)
        with open(self.cfg, "a") as f:
            f.write("# changed after the rehearsal\n")
        self.assertIsNone(workflow_gate._verified(tr, "server-a", "rollback.tested", None, evidence.node_id(self.d)))      # backup no longer matches the target

    def test_14_agent_written_gate_confirmation_is_not_a_gate(self):
        self.live()
        d2 = self.d + "-nogate"; self.addCleanup(shutil.rmtree, d2, True); os.makedirs(d2)
        evidence.Ledger(d2, "consents").append({"kind": "node_binding", "granted_on": TODAY, "expires_on": "2026-12-10", "payload": {"server": "server-a", "node": evidence.node_id(d2)}})
        evidence.record(d2, "server-a", "plan.set", "t", {}, {"plan_hash": self.plan_hash}, "OK", ttl=86400)
        cmd = "pacman -S openssh"
        pid = evidence.Trust(d2).current_plan("server-a")["id"]
        evidence.Ledger(d2, "consents").append({"kind": "operation", "granted_on": TODAY, "expires_on": "2026-12-10",
                                                "payload": {"server": "server-a", "stage": "upgrade", "plan_hash": self.plan_hash, "plan_record": pid, "command": cmd}})
        s = json.load(open(self.state))                                      # state.json (agent-writable) says every gate is confirmed
        self.assertTrue(s["servers"]["server-a"]["gates"])
        c = workflow_gate.check(cmd, d2, self.state, "server-a", TODAY)
        self.assertEqual(c[0], 10); self.assertIn("gate not confirmed by the user in the ledger", c[2][0])

    def test_17_old_approval_after_plan_change_is_void(self):
        self.approve("upgrade", "pacman -S openssh"); self.assertEqual(self.gate("pacman -S openssh")[0], 0)
        self.set_plan("e" * 64)
        self.assertEqual(self.gate("pacman -S openssh")[0], 10)

    def test_18_old_approval_after_returning_to_the_previous_plan_hash_is_void(self):
        self.approve("upgrade", "pacman -S openssh"); self.assertEqual(self.gate("pacman -S openssh")[0], 0)
        self.set_plan("f" * 64); self.set_plan(PLAN)                         # back to the very same hash
        self.confirm_gates(); self.rollback_tested()
        self.assertEqual(self.gate("pacman -S openssh")[0], 10)             # the approval belongs to the earlier plan record
        self.approve("upgrade", "pacman -S openssh"); self.assertEqual(self.gate("pacman -S openssh")[0], 0)        # a NEW user approval works

    def test_19_user_statement_of_no_fallback_contradicting_the_automatic_probe_fails(self):
        conn = {"kex": "mlkem768x25519-sha256", "host_sig": "ssh-mldsa44-ed25519", "host_cert": {"present": False, "ca_sig": None}, "user_cert": {"present": False, "ca_sig": None},
                "outcome": "authenticated", "auth_final_success": True, "cipher_c2s": {"cipher": "aes256-gcm@openssh.com", "mac": None},
                "cipher_s2c": {"cipher": "aes256-gcm@openssh.com", "mac": None}, "mux_reused": False, "mux_disabled": True,
                "auth_stages": [{"method": "publickey", "signature_performed": True, "sig_algorithm": "ssh-mldsa44-ed25519", "succeeded": True}]}
        self.consent("attestation", {"name": "no_classical_fallback:deployment", "server": "server-a", "value": True})
        evidence.record(self.d, "server-a", "connection.deployment", "t", {"dest_port": 2222}, conn, "OK", transport="deployment", inputs={"files": [self.cfg]})
        self.listeners([{"host": "127.0.0.1", "port": 2222, "exposure": "loopback", "is_ssh": True, "classical_kex_accepted": True}])
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertIs(ev["deployment"]["fallback_to_classical"], True)
        st, why = pe.eval_transport(ev["deployment"], pe.load_db(), pe.parse_day(TODAY), ev, "deployment", None)
        self.assertEqual(st, pe.FAIL, why)


class Regressions(V3):
    """Real defects found while building 3.0.0 (each failed before the fix)."""

    def test_sshd_T_output_with_CamelCase_keywords_is_parsed(self):
        out = "Port 2222\nListenAddress 127.0.0.1:2222\nKexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n" \
              "PermitRootLogin no\nAllowTcpForwarding no\nAllowStreamLocalForwarding no\nGatewayPorts no\nAllowUsers deploy\n"
        orig = subprocess.run
        class P:
            returncode, stdout, stderr = 0, out, ""
        subprocess.run = lambda *a, **k: P()
        try:
            b = evidence.collect_sshd(self.d, "server-a", sshd_config=self.cfg)
        finally:
            subprocess.run = orig
        r = b["result"]
        self.assertEqual(r["ports"], ["2222"]); self.assertEqual(r["offered"]["kex"], ["mlkem768x25519-sha256"]); self.assertTrue(r["restricted_users"])

    def test_portable_suffix_is_part_of_the_version(self):
        self.assertEqual(evidence.parse_version("OpenSSH_9.9p2, OpenSSL 3.0"), "9.9p2")
        self.assertEqual(inventory.parse_banner("SSH-2.0-OpenSSH_9.9p2 Debian-1")["version"], "9.9p2")
        db = {"coverage": "partial", "checked_on": TODAY, "entries": [{"id": "X", "affects_server": True, "introduced": "9.0", "fixed_upstream": "9.9p2"}]}
        self.assertEqual(advisory.component_status("server", "9.9p1", "upstream", None, TODAY, db)[0], "vulnerable")
        self.assertEqual(advisory.component_status("server", "9.9p2", "upstream", None, TODAY, db)[0], "unknown")     # partial data never says patched

    def test_shipped_advisory_data_flags_a_known_old_server_and_never_claims_patched(self):
        db = advisory.load_advisories()
        self.assertNotEqual(db["coverage"], "complete")            # the research could not read the whole page: honest, so nothing is ever 'patched'
        st, why = advisory.component_status("server", "9.7", "upstream", None, TODAY, db)
        self.assertEqual(st, "vulnerable"); self.assertIn("CVE-2024-6387", " ".join(why))
        self.assertEqual(advisory.component_status("server", "10.6p1", "upstream", None, TODAY, db)[0], "unknown")

    def test_distro_packages_without_a_fixed_version_stay_unknown(self):
        db = advisory.load_advisories()
        self.assertEqual(advisory.component_status("server", "9.7", "distro", "9.7p1-1", TODAY, db, os_id="arch")[0], "unknown")


class SurvivorPins(V3):
    """Targeted pins for mutants that survived the first mutation run (exceptions.py / operations.py). Not message text: decisions."""

    def v(self, **kw):
        return dict({"kind": "enable_algorithm", "purpose": "user_sig", "algorithm": "ssh-ed25519", "principal": None}, **kw)

    def test_principal_scope_must_match_exactly(self):
        g = {"kind": "enable_algorithm", "purpose": "user_sig", "algorithm": "ssh-ed25519"}
        self.assertTrue(exceptions.grant_matches(g, self.v()))
        self.assertFalse(exceptions.grant_matches(g, self.v(principal="User legacy")))                    # a Match-scoped violation needs a scoped grant
        self.assertTrue(exceptions.grant_matches(dict(g, principal="User legacy"), self.v(principal="User legacy")))
        self.assertFalse(exceptions.grant_matches(dict(g, principal="User legacy"), self.v()))
        self.assertFalse(exceptions.grant_matches(dict(g, principal="User other"), self.v(principal="User legacy")))

    def test_malformed_grants_and_other_kinds_never_match(self):
        self.assertFalse(exceptions.grant_matches("enable_algorithm", self.v()))
        self.assertFalse(exceptions.grant_matches(None, self.v()))
        self.assertFalse(exceptions.grant_matches({"kind": "open_firewall", "setting": "x"}, self.v()))

    def test_no_violation_needs_no_exception_and_a_broken_ledger_or_missing_plan_covers_nothing(self):
        self.assertEqual(exceptions.authorize([], self.d, "server-a", self.instance, "sshd", TODAY)[0], True)
        viol = [self.v()]
        self.assertFalse(exceptions.authorize(viol, self.d + "-empty", "server-a", self.instance, "sshd", TODAY)[0])      # no ledger/plan at all
        open(os.path.join(self.d, "consents.jsonl"), "a").write("garbage\n")
        ok, why = exceptions.authorize(viol, self.d, "server-a", self.instance, "sshd", TODAY)
        self.assertFalse(ok); self.assertIn("ledger failed verification", why[0])

    def test_missing_plan_record_covers_nothing(self):
        d2 = self.d + "-noplan"; self.addCleanup(shutil.rmtree, d2, True)
        evidence.Ledger(d2, "consents").append({"kind": "node_binding", "granted_on": TODAY, "expires_on": "2026-12-10", "payload": {"server": "server-a", "node": evidence.node_id(d2)}})
        ok, why = exceptions.authorize([self.v()], d2, "server-a", self.instance, "sshd", TODAY)
        self.assertFalse(ok); self.assertIn("no plan record", why[0])

    def test_live_exposure_counts_only_listeners_of_the_instance_and_is_public_when_unknown(self):
        tr = evidence.Trust(self.d, TODAY)
        self.assertEqual(exceptions.live_exposure(tr, "server-a", self.instance), "public")                  # nothing known = conservative
        self.live("loopback", 2222)
        evidence.record(self.d, "server-a", "paths.listening", "t", {}, {"listeners": [
            {"host": "127.0.0.1", "port": 2222, "exposure": "loopback", "is_ssh": True},
            {"host": "0.0.0.0", "port": 9999, "exposure": "public", "is_ssh": True},                          # ANOTHER sshd: not this instance
            {"host": "0.0.0.0", "port": 2222, "exposure": "public", "is_ssh": False}]}, "OK", inputs={"files": [self.cfg]})   # not SSH: ignored
        tr = evidence.Trust(self.d, TODAY)
        self.assertEqual(exceptions.live_exposure(tr, "server-a", self.instance), "loopback")
        self.assertEqual(exceptions.live_exposure(tr, "server-a", "cfg:unknown"), "public")

    def test_a_new_public_listener_needs_an_exception_that_allows_public(self):
        self.live("loopback")
        self.exception([{"kind": "open_listener", "interface": "203.0.113.9", "port": 2222}], exposure="loopback")
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("ListenAddress 127.0.0.1", "ListenAddress 203.0.113.9"))), "vulnerable")
        self.assertEqual(c[0], 20)                                    # the violation is public although today's live exposure is loopback

    def test_parser_details(self):
        cfg = operations.parse_sshd("# c\n\nPort=2222\nMatch User bob\nPasswordAuthentication yes\nMatch all\nX11Forwarding no\n")
        self.assertEqual(cfg[("", "port")], ["2222"])
        self.assertEqual(cfg[("User bob", "passwordauthentication")], ["yes"])
        self.assertEqual(cfg[("", "x11forwarding")], ["no"])               # 'Match all' returns to the global scope
        self.assertNotIn(("User bob", "x11forwarding"), cfg)

    def test_include_glob_without_matches_is_fine_but_a_missing_literal_file_is_unknown(self):
        operations.parse_sshd("Include %s/none/*.conf\n" % self.d)
        with self.assertRaises(operations.ConfigUnknown):
            operations.parse_sshd("Include %s/none/literal.conf\n" % self.d)

    def test_include_inside_match_keeps_the_scope(self):
        inc = os.path.join(self.d, "inc.conf"); open(inc, "w").write("PasswordAuthentication yes\nPort 22\n")
        cfg = operations.parse_sshd("Match User bob\nInclude %s\n" % inc)
        self.assertEqual(cfg[("User bob", "passwordauthentication")], ["yes"])
        v = operations.config_effects(None, "Match User bob\nInclude %s\n" % inc, "/x")
        self.assertTrue([x for x in v if x["kind"] == "weaken_auth" and x["principal"] == "User bob"])


def only_own_tests(cls):
    """A Pins class reuses V3's helpers but must not re-run V3's tests."""
    for n in dir(V3):
        if n.startswith("test_") and n not in cls.__dict__:
            setattr(cls, n, None)
    return cls


only_own_tests(SurvivorPins)


@only_own_tests
class GatePins(V3):
    """Pins for mutants that survived in workflow_gate.py: postconditions, service stop, state-store stage, reload preconditions."""

    def reload_allowed(self):
        self.live()
        self.approve_cmd("upgrade", "systemctl reload sshd")
        return workflow_gate.check("systemctl reload sshd", self.d, self.state, "server-a", TODAY)

    def test_postconditions_stay_pending_until_evidence_is_collected_AFTER_the_operation(self):
        self.live()
        self.assertEqual(self.reload_allowed()[0], 0)                       # records op.authorized with its post list
        ok, why = workflow_gate.post_ok(self.d, "server-a", TODAY)
        self.assertFalse(ok); self.assertTrue(any("server.config" in w for w in why)); self.assertTrue(any("software.version" in w for w in why))
        import time as _t; _t.sleep(1.1)                                    # records are second-resolution
        for chk in ("server.config", "paths.listening", "software.version"):
            evidence.record(self.d, "server-a", chk, "t", {"instance": self.instance} if chk == "server.config" else {}, {"ports": ["2222"], "listeners": [], "listen": ["127.0.0.1:2222"]}, "OK",
                            inputs={"files": [self.cfg]})
        ok, why = workflow_gate.post_ok(self.d, "server-a", TODAY)
        self.assertTrue(ok, why); self.assertEqual(why, ["postconditions satisfied"])

    def test_evidence_collected_before_the_operation_does_not_satisfy_its_postcondition(self):
        self.live()
        for chk in ("software.version",):
            evidence.record(self.d, "server-a", chk, "t", {}, {}, "OK", inputs={"files": [self.cfg]})
        self.assertEqual(self.reload_allowed()[0], 0)
        self.assertFalse(workflow_gate.post_ok(self.d, "server-a", TODAY)[0])

    def test_postconditions_of_another_plan_or_server_are_not_counted_and_a_broken_ledger_or_no_plan_fails(self):
        self.assertEqual(self.reload_allowed()[0], 0)
        self.set_plan("9" * 64)                                              # the authorisation belongs to the old plan record: nothing pending for the new one
        self.assertTrue(workflow_gate.post_ok(self.d, "server-a", TODAY)[0])
        self.assertTrue(workflow_gate.post_ok(self.d, "server-b", TODAY)[0] is False)      # no plan for another server
        open(os.path.join(self.d, "evidence.jsonl"), "a").write("garbage\n")
        ok, why = workflow_gate.post_ok(self.d, "server-a", TODAY)
        self.assertFalse(ok); self.assertEqual(why, ["ledger failed verification"])

    def test_post_cli_reports_pending_and_ok(self):
        self.assertEqual(self.reload_allowed()[0], 0)
        r = subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "workflow_gate.py"), "post", "--store", self.d, "--server", "server-a", "--today", TODAY],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 10); self.assertIn("POST_PENDING", r.stdout)

    def test_stopping_the_ssh_service_needs_postconditions_and_the_legacy_disable_conditions(self):
        self.live()
        self.assertEqual(self.reload_allowed()[0], 0)
        self.approve_cmd("upgrade", "systemctl stop sshd")
        c = workflow_gate.check("systemctl stop sshd", self.d, self.state, "server-a", TODAY)
        self.assertEqual(c[0], 10); self.assertTrue(any("re-collect" in w for w in c[2]))               # postconditions of the reload are pending
        c = workflow_gate.check("systemctl stop sshd", self.d, os.path.join(self.d, "no-state.json"), "server-a", TODAY)
        self.assertEqual(c[0], 10); self.assertIn("no workflow state", " ".join(c[2]))
        self.assertTrue(any("connector" in w or "not PASS" in w or "gate not confirmed" in w for w in state_store.Store(self.state).can_disable_legacy("server-a")[1]))

    def test_upgrade_stage_also_needs_the_workflow_state_but_test_stage_does_not(self):
        self.write_state()
        s = json.load(open(self.state)); s["servers"]["server-a"]["checks"] = {}; json.dump(s, open(self.state, "w"))
        self.approve("upgrade", "pacman -S openssh"); c = self.gate("pacman -S openssh")
        self.assertEqual(c[0], 10); self.assertIn("workflow state does not allow the upgrade stage", c[2][0])
        self.approve("test", "pacman -S openssh"); self.assertEqual(self.gate("pacman -S openssh")[0], 0)

    def test_reload_needs_fresh_audited_state_on_the_bound_machine(self):
        self.assertEqual(workflow_gate.check("systemctl reload sshd", self.d, self.state, "server-a", TODAY)[0], 10)          # no approval yet
        self.approve_cmd("upgrade", "systemctl reload sshd")
        c = workflow_gate.check("systemctl reload sshd", self.d, self.state, "server-a", TODAY)
        self.assertEqual(c[0], 10); self.assertIn("not proven equal to the audited one", c[2][0])                           # no instance evidence at all
        self.live()
        self.assertEqual(workflow_gate.check("systemctl reload sshd", self.d, self.state, "server-a", TODAY)[0], 0)

    def test_rollback_must_be_tested_for_every_changing_operation_and_the_failed_record_wins(self):
        self.live()
        self.rollback_tested("FAILED")                                       # the NEWEST record failed: older OK must not rescue it
        for cmd in ("pacman -S openssh", "systemctl reload sshd", "ufw allow 22"):
            self.approve("upgrade" if cmd != "ufw allow 22" else "vulnerable", cmd, instance=self.instance)
            c = workflow_gate.check(cmd, self.d, self.state, "server-a", TODAY)
            self.assertEqual(c[0], 10, cmd); self.assertIn("not TESTED", " ".join(c[2]), cmd)

    def test_policy_run_is_recorded_and_blocking_reasons_name_the_failing_rows(self):
        self.approve("operate", "kamal deploy")
        c = self.gate("kamal deploy")
        self.assertEqual(c[0], 20); self.assertIn("blocks new operations", c[2][0]); self.assertIn("=UNKNOWN", c[2][0])

    def test_vulnerable_stage_without_a_violation_or_with_unknown_effects_is_refused(self):
        self.approve("vulnerable", "pacman -S openssh", instance=self.instance)
        c = self.gate("pacman -S openssh"); self.assertEqual(c[0], 20); self.assertIn("creates no violation", c[2][0])
        self.approve("vulnerable", "kamal deploy"); c = self.gate("kamal deploy")
        self.assertEqual(c[0], 20); self.assertIn("cannot be determined", c[2][0])


class ReviewRegressions(unittest.TestCase):
    """Findings of the independent reviewer (each reproduced first, then fixed)."""

    def test_r3_package_commands_with_options_removals_or_sudo_tricks_are_unknown(self):
        for c in ("pacman -S openssh --noconfirm --config=/tmp/evil.conf", "pacman -S openssh --overwrite=*", "pacman -Rns openssh", "pacman -U openssh",
                  "apt-get install openssh-server -oAPT::Update::Pre-Invoke::=/tmp/x", "apt-get install openssh-server --allow-unauthenticated",
                  "dnf install openssh --nogpgcheck --setopt=reposdir=/tmp/r", "sudo -i pacman -Rns openssh", "sudo -- pacman -Rns openssh",
                  "sshd -t -E /etc/cron.d/x"):
            self.assertFalse(operations.analyze(c).known, c)
        for c in ("pacman -S openssh", "pacman -Syu openssh --noconfirm", "sudo apt-get install -y openssh-server", "dnf upgrade openssh"):
            self.assertEqual(operations.analyze(c).op, "package_update", c)

    def test_r4_rollback_guard_must_be_the_skill_copy_with_allowlisted_commands(self):
        rg = os.path.join(helpers.SCRIPTS, "rollback_guard.py")
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        t, c = os.path.join(d, "t"), os.path.join(d, "c"); open(t, "w").write(PQ_CFG); open(c, "w").write(PQ_CFG)
        base = "python3 %s apply --target %s --candidate %s --backup-dir %s --confirm-file %s" % (rg, t, c, d, d + "/x")
        self.assertTrue(operations.analyze(base + " --validate-cmd 'sshd -t -f {file}' --reload-cmd 'systemctl reload sshd'").known)
        self.assertFalse(operations.analyze(base + " --validate-cmd 'sh evil {file}' --reload-cmd 'systemctl reload sshd'").known)
        self.assertFalse(operations.analyze(base + " --validate-cmd 'true {file}' --reload-cmd 'sh evil'").known)
        self.assertFalse(operations.analyze(base.replace(rg, "/tmp/evil/rollback_guard.py") + " --reload-cmd true").known)
        self.assertFalse(operations.analyze(base + " --target /other --reload-cmd true").known)           # duplicate option = ambiguous
        weak = os.path.join(d, "t.bak"); open(weak, "w").write(PQ_CFG.replace("PasswordAuthentication no", "PasswordAuthentication yes"))
        e = operations.analyze("python3 %s restore --target %s --backup-dir %s --reload-cmd true" % (rg, t, d))
        self.assertEqual(e.op, "rollback_restore"); self.assertTrue([v for v in e.violations if v["kind"] == "weaken_auth"])    # a weak backup is a violation too

    def test_r1_r2_collectors_never_run_agent_supplied_commands(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        cfg = os.path.join(d, "cfg"); open(cfg, "w").write('Match exec "touch %s/pwn"\nHost x\n' % d)
        self.assertTrue(evidence.unsafe_ssh_config(cfg)); self.assertIsNone(evidence._ssh_g("x", cfg)); self.assertFalse(os.path.exists(os.path.join(d, "pwn")))
        b = evidence.collect_connection(os.path.join(d, "s"), "server-a", "x", "primary", cfg)
        self.assertEqual(b["status"], "FAILED")
        open(cfg, "w").write("ProxyCommand sh -c evil\n"); self.assertTrue(evidence.unsafe_ssh_config(cfg))
        open(cfg, "w").write("Host x\n  Port 22\n"); self.assertFalse(evidence.unsafe_ssh_config(cfg))

    def test_r8_anchor_follows_symlinks_and_a_garbled_anchor_is_an_error(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        S, L = os.path.join(d, "S"), os.path.join(d, "L")
        evidence.record(S, "a", "x", "t", {}, {}, "OK"); evidence.record(S, "a", "y", "t", {}, {}, "OK")
        os.symlink(S, L)
        lines = open(os.path.join(S, "evidence.jsonl")).read().splitlines()
        open(os.path.join(S, "evidence.jsonl"), "w").write(lines[0] + "\n")
        self.assertIsNotNone(evidence.Ledger(L, "evidence").read()[1])             # truncation seen through the symlink spelling too
        anc = evidence.Ledger(S, "evidence").anchor
        open(anc, "w").write("x")
        self.assertIn("garbled", evidence.Ledger(S, "evidence").read()[1])

    def test_r9_listen_address_names_are_public_only_literals_are_local(self):
        for a, e in (("127.0.0.1", "loopback"), ("::1", "loopback"), ("[::1]", "loopback"), ("10.1.2.3", "internal"), ("fd00::1", "internal"),
                     ("127.evil.example.com", "public"), ("10.evil.example.com", "public"), ("localhost", "public"), ("0.0.0.0", "public"), ("", "public"), ("203.0.113.9", "public")):
            self.assertEqual(operations.exposure_of(a), e, a)

    def test_r10_include_with_equals_is_fingerprinted(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        inc, main = os.path.join(d, "inc.conf"), os.path.join(d, "main")
        open(inc, "w").write("PasswordAuthentication no\n"); open(main, "w").write("Include=%s\n" % inc)
        h1 = evidence.current_inputs_hash({"files": [main]})
        open(inc, "w").write("PasswordAuthentication yes\n")
        self.assertNotEqual(h1, evidence.current_inputs_hash({"files": [main]}))

    def test_r11_more_weakening_keywords_are_violations(self):
        for line in ("Ciphers 3des-cbc", "MACs hmac-md5", "AuthorizedKeysCommand /tmp/x", "PermitUserEnvironment yes", "PermitUserRC yes", "TrustedUserCAKeys /tmp/ca"):
            v = operations.config_effects(PQ_CFG, PQ_CFG + line + "\n", "/x")
            self.assertTrue(v, line)


class ReviewRegressionsGate(V3):
    def test_r5_rollback_rehearsal_of_another_file_does_not_count(self):
        self.live()
        evidence.record(self.d, "server-a", "rollback.tested", "t", {}, {"problems": [], "target": "/tmp/dummy.conf"}, "OK", inputs={"files": [self.cfg]})
        c = self.run_gate(self.apply_cmd(self.candidate(PQ_CFG.replace("Port 2222", "Port 2223"))))
        self.assertEqual(c[0], 10); self.assertIn("not TESTED", " ".join(c[2]))

    def test_r6_approval_binds_the_content_reviewed_at_proposal(self):
        import consent
        cand = self.candidate(PQ_CFG); cmd = self.apply_cmd(cand)
        reviewed = evidence.current_inputs_hash({"files": operations.input_files(cmd)})
        self.candidate(PQ_CFG.replace("PasswordAuthentication no", "PasswordAuthentication yes"))        # swapped before the human's approval call
        ns = type("A", (), dict(what="operation", store=self.d, server="server-a", stage="upgrade", plan_hash=self.plan_hash, command=cmd, service="sshd",
                                instance=self.instance, days=1, expected_files_hash=reviewed, file=None, name=None, value=None, measure=None, public_exposure=False))
        with self.assertRaises(SystemExit) as cm:
            consent.grant(ns, confirm=lambda m: True)
        self.assertIn("changed since", str(cm.exception))

    def test_r7_an_executed_approval_is_consumed(self):
        self.approve("upgrade", "pacman -S openssh")
        self.assertEqual(self.gate("pacman -S openssh")[0], 0)
        tr = evidence.Trust(self.d, TODAY); plan = tr.current_plan("server-a")
        op = workflow_gate.matching_operation(tr, "pacman -S openssh", "server-a", plan)
        evidence.record(self.d, "server-a", "op.executed", "t", {}, {"consent_id": op["id"]}, "OK")
        self.assertEqual(self.gate("pacman -S openssh")[0], 10)                                              # same approval cannot run it again
        self.approve("upgrade", "pacman -S openssh"); self.assertEqual(self.gate("pacman -S openssh")[0], 0)  # a fresh human approval can

    def test_r12_ambiguous_target_is_refused(self):
        self.live()
        cmd = self.apply_cmd(self.candidate(PQ_CFG)) + " --target /etc/other"
        self.assertFalse(operations.analyze(cmd).known)


class HookFailClosed(unittest.TestCase):
    def test_a_crash_inside_the_hook_blocks_instead_of_letting_the_command_run(self):
        env = dict(os.environ, SSH_SECURITY_STORE="/nonexistent/store", SSH_SECURITY_STATE="/nonexistent/state.json", SSH_SECURITY_SERVER="server-a",
                   PYTHONPATH="/nonexistent")
        code = ("import sys, json; sys.path.insert(0, %r); import workflow_gate\n"
                "workflow_gate.check = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom'))\n"
                "import claude_hook; claude_hook.guarded()" % helpers.SCRIPTS)
        r = subprocess.run([sys.executable, "-c", code], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "systemctl restart sshd"}}),
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)            # exit 2 = blocking in Claude Code
        self.assertIn('"permissionDecision": "deny"', r.stdout)


class Sources(unittest.TestCase):
    def test_every_claim_has_its_own_source_and_date_or_is_unknown(self):
        import sources
        d = sources.load()
        for c in d["components"]:
            for k, v in c["claims"].items():
                if v["source"] is None:
                    self.assertEqual(sources.claim_state(v, TODAY), "UNKNOWN", (c["component"], k))
                else:
                    self.assertTrue(v["checked_on"], (c["component"], k))

    def test_unproven_or_unstated_support_is_never_supported(self):
        import sources
        self.assertEqual(sources.state("Net::SSH", "pq_kex", TODAY), "UNKNOWN")
        self.assertEqual(sources.state("Kamal", "pq_kex", TODAY), "UNKNOWN")
        self.assertEqual(sources.state("OpenSSH", "pq_kex", TODAY), "SUPPORTED")
        self.assertEqual(sources.state("OpenSSH", "pq_host_auth", TODAY), "EXPERIMENTAL")

    def test_staleness_is_per_claim_and_blocks_reliance(self):
        import sources
        self.assertEqual(sources.state("OpenSSH", "pq_kex", "2027-02-01"), "STALE")
        self.assertEqual(sources.claim_state({"status": "supported-stable", "source": "u", "checked_on": "2026-12-05"}, TODAY), "STALE")   # future-dated


class TypedOperations(unittest.TestCase):
    def test_shell_operators_and_unknown_commands_have_unknown_effects(self):
        for c in ("systemctl reload sshd; systemctl stop foo", "pacman -S openssh && rm -rf /", "echo x > /etc/ssh/sshd_config", "sed -i s/no/yes/ /etc/ssh/sshd_config",
                  "kamal deploy", "pacman -S openssh evil-package", "apt-get install openssh-server curl"):
            self.assertFalse(operations.analyze(c).known, c)

    def test_known_operations(self):
        self.assertEqual(operations.analyze("pacman -Syu openssh").op, "package_update")
        self.assertEqual(operations.analyze("sshd -t -f /tmp/x").op, "sshd_test")
        self.assertEqual(operations.analyze("ufw allow 22").violations[0]["kind"], "open_firewall")

    def test_config_effects_names_every_violation_with_its_fields(self):
        old = PQ_CFG
        new = PQ_CFG.replace("ListenAddress 127.0.0.1", "ListenAddress 203.0.113.9").replace("HostKeyAlgorithms ssh-mldsa44-ed25519", "HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519")
        v = operations.config_effects(old, new, "/nonexistent")
        kinds = {(x["kind"], x.get("purpose"), x.get("algorithm"), x.get("exposure")) for x in v}
        self.assertIn(("enable_algorithm", "host_sig", "ssh-ed25519", None), kinds)
        self.assertIn(("open_listener", None, None, "public"), kinds)


if __name__ == "__main__":
    unittest.main()
