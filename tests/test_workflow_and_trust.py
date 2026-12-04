"""Consent registry, evidence store, workflow gate, hook integration and key-content protection."""
import datetime
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import helpers
import evidence
import policy_engine as pe
import safety_gate
import workflow_gate
import claude_hook

TODAY = "2026-12-04"
PLAN = "a" * 64
CMD = "kamal deploy"


PKG = "pacman -S openssh"          # a typed operation with known effects (OpenSSH package update)
GATES = ("independent_access_verified", "existing_session_preserved", "rollback_plan_prepared", "console_access_verified_by_user")


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sshsec-wf-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state.json")
        self.cfg = os.path.join(self.d, "sshd_config")
        with open(self.cfg, "w") as f:
            f.write("Port 2222\nListenAddress 127.0.0.1\nPasswordAuthentication no\n")
        import state_store
        self.gates = {g: 1 for g in state_store.GATES}
        self.write_state()
        self.consent("node_binding", {"server": "server-a", "node": evidence.node_id(self.d)})
        self.set_plan(PLAN)
        self.confirm_gates()
        self.rollback_tested()

    def consent(self, kind, payload, **kw):
        body = {"kind": kind, "granted_on": TODAY, "granted_at": TODAY + "T10:00:00Z", "expires_on": "2026-12-10", "payload": payload}
        body.update(kw)
        return evidence.Ledger(self.d, "consents").append(body)

    def set_plan(self, h):
        self.plan_id = evidence.record(self.d, "server-a", "plan.set", "t", {}, {"plan_hash": h}, "OK", ttl=86400)["id"]
        self.plan_hash = h

    def confirm_gates(self, names=GATES):
        for g in names:
            self.consent("gate", {"name": g, "server": "server-a", "plan_record": self.plan_id})

    def rollback_tested(self, status="OK"):
        return evidence.record(self.d, "server-a", "rollback.tested", "t", {}, {"problems": [], "target": os.path.realpath(self.cfg)}, status, inputs={"files": [self.cfg]})

    def write_state(self, plan=PLAN, plan_t=None, gates=None):
        with open(self.state, "w") as f:
            import state_store
            checks = {c: {"status": "PASS", "note": "", "t": 1} for c in ["audit_complete", "plan_complete"] + state_store.REQUIRED_TESTS}
            json.dump({"version": 1, "servers": {"server-a": {"plan_hash": plan, "plan_t": plan_t or int(time.time()), "gates": self.gates if gates is None else gates,
                                                              "checks": checks, "approvals": [{"stage": "upgrade", "commands": [], "plan_hash": plan, "t": 1}],
                                                              "log": []}}}, f)

    def approve(self, stage, cmd=CMD, plan=None, expires="2026-12-10", **payload):
        pl = {"server": "server-a", "stage": stage, "plan_hash": plan or self.plan_hash, "plan_record": self.plan_id, "command": cmd, "service": "sshd", "instance": None}
        pl.update(payload)
        return self.consent("operation", pl, expires_on=expires)

    def gate(self, cmd=CMD):
        return workflow_gate.check(cmd, self.d, self.state, "server-a", TODAY)


class Consent(Base):
    def run_consent(self, *args, stdin=""):
        # start_new_session drops the controlling terminal: exactly the situation of an agent's shell
        return subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "consent.py")] + list(args), input=stdin, capture_output=True, text=True,
                              start_new_session=True)

    def test_grant_refuses_without_a_human_terminal_and_writes_nothing(self):
        before = len(evidence.Ledger(self.d, "consents").read()[0])
        for args in (("grant", "attest", "--store", self.d, "--server", "server-a", "--name", "recovery_verified"),
                     ("grant", "operation", "--store", self.d, "--server", "server-a", "--stage", "operate", "--plan-hash", self.plan_hash, "--command", CMD)):
            r = self.run_consent(*args, stdin="yes\n")
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("no controlling terminal", r.stderr)
        self.assertEqual(len(evidence.Ledger(self.d, "consents").read()[0]), before)       # nothing was added to the consent ledger

    def test_piped_confirmation_or_code_guess_is_not_consent(self):
        r = self.run_consent("grant", "decline", "--store", self.d, "--file", "/dev/null", "--measure", "monitoring", stdin="000000\n")
        self.assertNotEqual(r.returncode, 0)

    def test_attestations_are_labelled_user_confirmed_never_automatic(self):
        evidence.Ledger(self.d, "consents").append({"kind": "attestation", "granted_on": TODAY, "expires_on": "2026-12-30",
                                                    "payload": {"name": "recovery_verified", "server": "server-a", "value": True}})
        evidence.record(self.d, "server-a", "software.version", "t", {}, {"version_ok": True, "running_matches_verified": True}, "OK")
        out = evidence.summary(self.d, "server-a")
        self.assertIn("USER-CONFIRMED attestation", out); self.assertIn("AUTOMATIC software.version", out)
        ev, trusted, tr = evidence.assemble(self.d, "server-a", TODAY)
        self.assertTrue(ev["recovery"])                                   # accepted as an input, but only because a human typed it
        e = tr.attestation("recovery_verified", "server-a"); self.assertEqual(e["kind"], "attestation")
        self.assertNotEqual(e["kind"], "automatic")

    def test_expired_future_dated_and_other_server_attestations_are_ignored(self):
        L = evidence.Ledger(self.d, "consents")
        L.append({"kind": "attestation", "granted_on": TODAY, "expires_on": "2026-12-01", "payload": {"name": "recovery_verified", "server": "server-a"}})
        L.append({"kind": "attestation", "granted_on": "2026-12-05", "expires_on": "2026-12-30", "payload": {"name": "recovery_verified", "server": "server-a"}})
        L.append({"kind": "attestation", "granted_on": TODAY, "expires_on": "2026-12-30", "payload": {"name": "recovery_verified", "server": "server-b"}})
        self.assertIsNone(evidence.Trust(self.d, TODAY).attestation("recovery_verified", "server-a"))


class Evidence(Base):
    def test_record_has_all_required_fields_and_hash_chain(self):
        b = evidence.record(self.d, "server-a", "client.config", "ssh -G", {"dest_alias": "x"}, {"a": 1}, "OK", limitations=["l"], config_hash="h", transport="primary")
        for k in ("id", "kind", "check", "source", "executed_at", "scope", "tool_version", "result", "status", "expires_at", "limitations", "config_hash"):
            self.assertIn(k, b)
        self.assertEqual(b["scope"]["transport"], "primary"); self.assertEqual(b["kind"], "automatic")
        evidence.record(self.d, "server-a", "x", "s", {}, {}, "OK")
        self.assertEqual(evidence.Ledger(self.d, "evidence").read()[1], None)

    def test_forged_or_edited_or_reordered_entries_break_verification(self):
        evidence.record(self.d, "server-a", "a", "s", {}, {"v": 1}, "OK"); evidence.record(self.d, "server-a", "b", "s", {}, {"v": 2}, "OK")
        p = os.path.join(self.d, "evidence.jsonl"); lines = open(p).read().splitlines()
        open(p, "w").write("\n".join(reversed(lines)) + "\n")
        self.assertIsNotNone(evidence.Ledger(self.d, "evidence").read()[1])
        open(p, "w").write(lines[0].replace('"v": 1', '"v": 9') + "\n")
        self.assertIsNotNone(evidence.Ledger(self.d, "evidence").read()[1])
        open(p, "w").write("\n".join(lines) + "\n" + json.dumps({"seq": 2, "prev": "x", "body": {}, "mac": "y"}) + "\n")
        self.assertIsNotNone(evidence.Ledger(self.d, "evidence").read()[1])
        with self.assertRaises(RuntimeError):
            evidence.record(self.d, "server-a", "c", "s", {}, {}, "OK")      # appending to a broken ledger is refused

    def test_missing_key_means_untrusted(self):
        evidence.record(self.d, "server-a", "a", "s", {}, {}, "OK"); os.unlink(os.path.join(self.d, ".key"))
        ev, trusted, tr = evidence.assemble(self.d, "server-a", TODAY)
        self.assertFalse(trusted)

    def test_expired_failed_and_stale_config_evidence_is_not_used(self):
        evidence.record(self.d, "server-a", "client.config", "s", {}, {"client_offered": {"kex": ["x"]}}, "OK", ttl=-5)   # already expired
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY); self.assertNotIn("client_offered", ev)
        self.consent("node_binding", {"server": "server-a", "node": evidence.node_id(self.d)}) if False else None
        evidence.record(self.d, "server-a", "client.config", "s", {}, {"client_offered": {"kex": ["x"]}}, "OK", inputs={"files": [self.cfg]})
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY); self.assertIn("client_offered", ev)       # unchanged inputs: accepted
        with open(self.cfg, "a") as f:
            f.write("PermitRootLogin yes\n")                                                              # the file changed after collection
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertNotIn("client_offered", ev)                              # config changed after collection -> evidence void
        self.assertIn("client.config", ev["evidence_notes"]["stale"])
        evidence.record(self.d, "server-a", "client.config", "s", {}, {}, "FAILED")           # a newer FAILED record is not shadowed by the older OK
        ev, _, _ = evidence.assemble(self.d, "server-a", TODAY); self.assertNotIn("client_offered", ev)

    def test_store_assembly_alone_cannot_pass(self):
        evidence.record(self.d, "server-a", "software.version", "s", {}, {"version_ok": True, "running_matches_verified": True}, "OK")
        ev, trusted, tr = evidence.assemble(self.d, "server-a", TODAY)
        self.assertNotEqual(pe.evaluate(ev, TODAY, trusted=trusted, ledger=tr)["security_status"], "PASS")

    def test_paths_and_recovery_need_user_attestations_not_flags(self):
        ev = {"paths_complete": True, "recovery": True, "software": {"version_ok": True, "running_matches_verified": True}}
        ev2, _, _ = evidence.assemble(self.d, "server-a", TODAY)
        self.assertNotIn("paths_complete", ev2); self.assertIsNone(ev2["recovery"]); self.assertNotIn("software", ev2)


class Gate(Base):
    def patch_policy(self, status):
        orig = workflow_gate.pe.evaluate
        workflow_gate.pe.evaluate = lambda ev, today=None, db=None, trusted=False, ledger=None: {
            "security_status": status, "matrix": [("Recovery Access", "x", "y", status), ("Approved Exceptions", "x", "y", status)]}
        self.addCleanup(setattr, workflow_gate.pe, "evaluate", orig)

    def test_read_only_audit_is_always_allowed_even_without_state(self):
        c = workflow_gate.check("ssh -V", self.d, os.path.join(self.d, "none.json"), "server-a", TODAY)
        self.assertEqual((c[0], c[1]), (0, "audit"))

    def test_state_changing_command_without_user_approval_is_not_allowed(self):
        self.assertEqual(self.gate()[0], 10)

    def test_forbidden_is_denied_whatever_the_approval(self):
        self.approve("operate", "cat ~/.ssh/id_ed25519")
        self.assertEqual(self.gate("cat ~/.ssh/id_ed25519")[0], 20)

    def test_agent_written_state_approval_is_not_consent(self):
        s = json.load(open(self.state)); s["servers"]["server-a"]["approvals"] = [{"stage": "operate", "commands": [CMD], "plan_hash": PLAN}]
        s["servers"]["server-a"]["checks"] = {}
        json.dump(s, open(self.state, "w"))
        self.assertEqual(self.gate()[0], 10)

    def test_changing_the_plan_voids_the_approval(self):
        self.approve("upgrade", PKG); self.assertEqual(self.gate(PKG)[0], 0)
        self.set_plan("b" * 64); self.assertEqual(self.gate(PKG)[0], 10)

    def test_stale_plan_blocks(self):
        self.approve("upgrade", PKG)
        evidence.record(self.d, "server-a", "plan.set", "t", {}, {"plan_hash": PLAN}, "OK", ttl=-5)      # the newest plan record has expired
        code, _, why = self.gate(PKG); self.assertEqual(code, 10); self.assertIn("older than 24h", why[0])

    def test_approval_is_for_this_exact_command_and_server(self):
        self.approve("upgrade", PKG); self.assertEqual(self.gate(PKG + " --destroy")[0], 10)
        self.assertEqual(workflow_gate.check(PKG, self.d, self.state, "server-b", TODAY)[0], 10)

    def test_expired_approval_does_not_apply(self):
        self.approve("upgrade", PKG, expires="2026-12-01"); self.assertEqual(self.gate(PKG)[0], 10)

    def test_transitional_work_is_allowed_on_a_failing_infrastructure_but_needs_rollback_and_access(self):
        self.approve("upgrade", PKG)
        self.assertEqual(self.gate(PKG)[:2], (0, "transitional"))           # no policy PASS needed to MIGRATE away from FAIL
        self.set_plan(PLAN); self.approve("upgrade", PKG); self.confirm_gates(("independent_access_verified",)); c = self.gate(PKG)
        self.assertEqual(c[0], 10); self.assertIn("rollback_plan_prepared", " ".join(c[2]))    # the agent-written state.json gates do not count

    def test_operate_needs_policy_pass(self):
        self.approve("operate")
        for st in (pe.FAIL, pe.UNKNOWN, pe.BLOCKED, pe.PARTIAL):
            self.patch_policy(st); c = self.gate(); self.assertEqual((c[0], c[1]), (20, "operate"), st)
        self.patch_policy(pe.PASS); self.assertEqual(self.gate()[0], 0)
        self.patch_policy(pe.EXC); c = self.gate(); self.assertEqual(c[0], 0); self.assertIn("not PASS", c[2][0])

    def test_policy_is_always_run_at_operation_time_and_logged(self):
        self.approve("operate")
        c = self.gate()                                                     # real engine, empty store -> UNKNOWN -> denied
        self.assertEqual(c[0], 20)
        ents, _ = evidence.Ledger(self.d, "evidence").read()
        self.assertTrue(any(e["body"]["check"] == "policy.run" for e in ents))

    def test_creating_vulnerable_access_needs_an_exception_consent(self):
        self.approve("vulnerable", "ufw allow 22"); self.patch_policy(pe.PASS)
        c = workflow_gate.check("ufw allow 22", self.d, self.state, "server-a", TODAY)
        self.assertEqual((c[0], c[1]), (20, "vulnerable"))

    def test_broken_ledger_denies(self):
        self.approve("upgrade", PKG); p = os.path.join(self.d, "consents.jsonl"); open(p, "a").write("garbage\n")
        self.assertEqual(self.gate(PKG)[0], 20)

    def test_gate_exit_codes_are_nonzero_unless_allowed(self):
        r = subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "workflow_gate.py"), "check", "--store", self.d, "--state", self.state,
                            "--server", "server-a", "--today", TODAY, "--", CMD], capture_output=True, text=True)
        self.assertEqual(r.returncode, 10); self.assertIn("NOT_ALLOWED_YET", r.stdout)


class Hook(Base):
    def call(self, tool, inp, env=None):
        old = dict(os.environ); os.environ.update(env or {})
        for k in ("SSH_SECURITY_STORE", "SSH_SECURITY_STATE", "SSH_SECURITY_SERVER"):
            if not env or k not in env:
                os.environ.pop(k, None)
        sys.stdin = io.StringIO(json.dumps({"tool_name": tool, "tool_input": inp})); out = io.StringIO(); so = sys.stdout; sys.stdout = out
        try:
            claude_hook.main()
        finally:
            sys.stdout = so; sys.stdin = sys.__stdin__; os.environ.clear(); os.environ.update(old)
        return json.loads(out.getvalue())["hookSpecificOutput"] if out.getvalue() else None

    def env(self):
        return {"SSH_SECURITY_STORE": self.d, "SSH_SECURITY_STATE": self.state, "SSH_SECURITY_SERVER": "server-a"}

    def test_state_change_is_denied_by_the_hook_without_consent_when_enforcement_is_configured(self):
        r = self.call("Bash", {"command": CMD}, self.env()); self.assertEqual(r["permissionDecision"], "deny"); self.assertIn("workflow gate", r["permissionDecisionReason"])

    def test_with_user_consent_hook_still_asks_never_silently_allows(self):
        self.approve("upgrade", PKG); r = self.call("Bash", {"command": PKG}, self.env()); self.assertEqual(r["permissionDecision"], "ask")

    def test_without_configuration_hook_says_so_honestly(self):
        r = self.call("Bash", {"command": CMD}); self.assertEqual(r["permissionDecision"], "ask"); self.assertIn("NOT configured", r["permissionDecisionReason"])

    def test_read_only_passes_through_and_forbidden_is_denied(self):
        self.assertIsNone(self.call("Bash", {"command": "ssh -V"}, self.env()))
        self.assertEqual(self.call("Bash", {"command": "cat ~/.ssh/id_ed25519"}, self.env())["permissionDecision"], "deny")

    def test_agent_cannot_write_the_ledgers_or_read_the_integrity_key(self):
        for tool, inp in (("Write", {"file_path": "/home/u/proj/.ssh-security/consents.jsonl"}), ("Edit", {"file_path": ".ssh-security/evidence.jsonl"}),
                          ("Read", {"file_path": "/home/u/proj/.ssh-security/.key"})):
            self.assertEqual(self.call(tool, inp)["permissionDecision"], "deny", (tool, inp))
        self.assertEqual(self.call("Bash", {"command": "cat .ssh-security/.key"})["permissionDecision"], "deny")
        self.assertEqual(self.call("Bash", {"command": "echo x >> .ssh-security/consents.jsonl"})["permissionDecision"], "deny")

    def test_garbage_input_fails_closed(self):
        sys.stdin = io.StringIO("not json"); out = io.StringIO(); so = sys.stdout; sys.stdout = out
        try:
            claude_hook.main()
        finally:
            sys.stdout = so; sys.stdin = sys.__stdin__
        self.assertEqual(json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")


class KeyContent(Base):
    def test_private_key_with_arbitrary_name_is_detected_by_content(self):
        for name, body in (("backup-notes.txt", b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
                           ("deploy_thing", b"-----BEGIN RSA PRIVATE KEY-----\nxx\n"), ("x.dat", b"openssh-key-v1\x00\x00\x00"),
                           ("pk", b"PuTTY-User-Key-File-3: ssh-ed25519\n")):
            p = os.path.join(self.d, name); open(p, "wb").write(body)
            self.assertEqual(safety_gate.classify_path(p).verdict, "forbidden", name)
            for cmd in ("cat %s" % p, "head -3 %s" % p, "python3 -c 'print(1)' %s" % p, "cp %s /tmp/x" % p):
                self.assertEqual(safety_gate.classify(cmd).verdict, "forbidden", cmd)
            self.assertEqual(safety_gate.classify("stat -c %%a %s" % p).verdict, "read_only")      # metadata stays allowed

    def test_harmless_file_is_not_flagged(self):
        p = os.path.join(self.d, "notes.txt"); open(p, "w").write("hello")
        self.assertEqual(safety_gate.classify_path(p).verdict, "read_only")

    def test_real_hybrid_key_generated_by_openssh_is_protected_under_any_name(self):
        if "ssh-mldsa44-ed25519" not in subprocess.run(["ssh", "-Q", "sig"], capture_output=True, text=True).stdout.split():
            self.skipTest("SKIPPED: this OpenSSH has no ssh-mldsa44-ed25519")
        for t in ("ssh-mldsa44-ed25519", "ed25519", "rsa"):
            p = os.path.join(self.d, "innocuous-%s.cfg" % t)
            subprocess.run(["ssh-keygen", "-q", "-t", t, "-N", "", "-f", p], check=True)
            self.assertEqual(safety_gate.classify_path(p).verdict, "forbidden", t)
            self.assertEqual(safety_gate.classify("cat %s" % p).verdict, "forbidden", t)

    def test_hybrid_key_names_are_blocked_by_name_too(self):
        for n in ("id_mldsa44_ed25519", "~/keys/my-mldsa-key", "deploy_ml-dsa.pem", "id_custom_key"):
            self.assertEqual(safety_gate.classify("cat %s" % n).verdict, "forbidden", n)

    def test_dispatcher_no_longer_lets_the_agent_mutate_state_store_as_read_only(self):
        for sub in ("approve server-a upgrade --plan-hash x -- ls", "record server-a audit_complete PASS", "confirm server-a rollback_tested"):
            self.assertNotEqual(safety_gate.classify("python3 scripts/state_store.py " + sub).verdict, "read_only", sub)
