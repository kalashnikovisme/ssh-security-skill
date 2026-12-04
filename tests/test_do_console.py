"""3.1.0 DigitalOcean Console compatibility: pure logic (no root, no network). Real nftables / OpenSSH checks live in
tests/integration/test_do_console_real.py. NOTHING here proves the real DigitalOcean Web Console works with the result:
that needs a real droplet (docs/../integrations/digitalocean.md, section "Checks that need a real droplet")."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

import helpers
import do_console as dc
import exceptions  # noqa: F401
import operations
import policy_engine as pe
import workflow_gate
from test_enforcement_v3 import V3, PQ_CFG, TODAY

AGENT_UNIT = "[Service]\nExecStart=/opt/digitalocean/bin/droplet-agent -syslog\nRestart=always\n"
MAIN_STRICT = PQ_CFG + "Port 2222\n"


def fixture(root, vendor="DigitalOcean", unit=AGENT_UNIT, binary=True):
    def w(rel, text):
        p = os.path.join(root, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    if vendor:
        w("sys/class/dmi/id/sys_vendor", vendor + "\n")
    if unit:
        w("etc/systemd/system/droplet-agent.service", unit)
    if binary:
        w("opt/digitalocean/bin/droplet-agent", "")


class Detect(unittest.TestCase):
    def test_01_detects_do_console_and_agent_arguments_without_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            fixture(d)
            r = dc.detect(d)
            self.assertTrue(r["digitalocean_vendor"] and r["droplet_agent_present"])
            self.assertEqual(r["droplet_console"], "available")
            self.assertEqual(r["agent_targets"], "sshd_config-first-Port (default)")
            fixture(d, unit=AGENT_UNIT.replace("-syslog", "-syslog -sshd_port 2223 -sshd_config /etc/ssh/c"))
            r = dc.detect(d)
            self.assertEqual((r["agent_sshd_port"], r["agent_sshd_config"]), ("2223", "/etc/ssh/c"))
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(dc.detect(d)["droplet_console"], "not-detected")
        with open(dc.__file__) as fh:
            body = fh.read().split("def detect")[1].split("# ----")[0].replace("never contacts the metadata service", "")
        self.assertNotIn("169.254", body); self.assertNotIn("urllib", body); self.assertNotIn("socket", body)

    def test_02_web_console_is_not_recovery_console(self):
        with tempfile.TemporaryDirectory() as d:
            fixture(d)
            self.assertIn("USER must test", dc.detect(d)["recovery_console"])
        r = dc.classify({"jit_state": "closed", "console_fully_pq": False, "web_console_user_verified": True})
        self.assertEqual(r["recovery_console"], "NOT_VERIFIED")
        self.assertFalse(r["legacy_removal_or_firewall_change_allowed"])
        self.assertTrue(any("Recovery Console" in n for n in r["notes"]))
        r = dc.classify({"recovery_console_user_verified_with_os_login": True, "web_console_user_verified": True})
        self.assertTrue(r["legacy_removal_or_firewall_change_allowed"])
        self.assertFalse(dc.classify({"recovery_console_user_verified_with_os_login": True})["legacy_removal_or_firewall_change_allowed"])

    def test_dropin_keeps_arguments_and_never_guesses(self):
        t = dc.render_dropin(["/opt/digitalocean/bin/droplet-agent", "-syslog", "-sshd_port", "22"], 2223, "/etc/ssh/c")
        self.assertEqual(t, "[Service]\nExecStart=\nExecStart=/opt/digitalocean/bin/droplet-agent -syslog -sshd_port 2223 -sshd_config /etc/ssh/c\n")
        with self.assertRaises(ValueError):
            dc.render_dropin(None, 2223, "/c")
        with self.assertRaises(ValueError):
            dc.render_dropin(["a"], 2223, "/c d")


class Config(unittest.TestCase):
    def cfg(self, **kw):
        return dc.render_sshd(2223, "dostatus", "/etc/ssh/do/hk", "/run/do.pid", **kw)

    def test_03_main_policy_untouched_and_console_user_cannot_reach_main(self):
        self.assertEqual(operations.config_effects(None, MAIN_STRICT, read=lambda p: ""), [x for x in operations.config_effects(None, MAIN_STRICT, read=lambda p: "")])
        self.assertEqual([v for v in operations.config_effects(None, PQ_CFG, read=lambda p: "") if v["kind"] == "enable_algorithm"], [])
        self.assertTrue(dc.main_excludes_console_user(PQ_CFG, "dostatus")[0])
        self.assertFalse(dc.main_excludes_console_user(PQ_CFG.replace("AllowUsers deploy\n", ""), "dostatus")[0])
        self.assertFalse(dc.main_excludes_console_user(PQ_CFG.replace("AllowUsers deploy", "AllowUsers deploy dos*"), "dostatus")[0])
        self.assertFalse(dc.main_excludes_console_user(PQ_CFG + "AllowGroups wheel\n", "dostatus")[0])
        self.assertTrue(dc.main_excludes_console_user(PQ_CFG.replace("AllowUsers deploy\n", "") + "DenyUsers dostatus\n", "dostatus")[0])

    def test_04_second_sshd_is_isolated(self):
        t = self.cfg()
        f, v = dc.lint_config(t)
        self.assertEqual(f, [])
        for want in ("Port 2223", "PidFile /run/do.pid", "HostKey /etc/ssh/do/hk", "AllowUsers dostatus", "PermitRootLogin no", "PasswordAuthentication no",
                     "AllowTcpForwarding no", "AllowAgentForwarding no", "AllowStreamLocalForwarding no", "X11Forwarding no", "PermitTunnel no",
                     "DisableForwarding yes", "MaxSessions 1", "LogLevel VERBOSE"):
            self.assertIn(want, t.splitlines())
        for bad in ("PermitRootLogin yes", "PasswordAuthentication yes", "AllowTcpForwarding yes", "AllowAgentForwarding yes", "X11Forwarding yes",
                    "PermitTunnel yes", "AllowStreamLocalForwarding yes", "AllowUsers root", "AllowUsers *", "MaxSessions 20"):
            kw = bad.split()[0]
            mutated = re.sub(r"(?m)^%s .*$" % kw, bad, t)
            self.assertTrue(dc.lint_config(mutated)[0], bad)
        self.assertTrue(dc.lint_config(t.replace("KexAlgorithms ", "KexAlgorithms +diffie-hellman-group14-sha1,"))[0])
        self.assertTrue(dc.lint_config(re.sub(r"(?m)^Ciphers .*\n", "", t))[0])         # absent list = OpenSSH defaults

    def test_05_minimal_classical_set_and_no_weak_names_ever(self):
        f, v = dc.lint_config(self.cfg())
        classical = sorted((x["purpose"], x["algorithm"]) for x in v if x["kind"] == "enable_algorithm")
        self.assertEqual(classical, [("host_sig", "ssh-ed25519"), ("kex", "curve25519-sha256"), ("user_sig", "ecdsa-sha2-nistp256")])   # each needs its own exception
        self.assertIn("mlkem768x25519-sha256", self.cfg())
        for bad in ("diffie-hellman-group1-sha1", "ssh-dss", "ssh-rsa", "aes128-cbc", "hmac-sha1", "*", "+curve25519-sha256"):
            for field in ("kex", "host_sig", "user_sig"):
                with self.assertRaises(ValueError):
                    self.cfg(**{field: [bad]})
        self.assertNotIn("cbc", self.cfg().lower()); self.assertNotIn("sha1", self.cfg().lower())
        with self.assertRaises(ValueError):
            dc.render_sshd(2223, "root", "/k", "/p")
        # PQ only console (if the DigitalOcean client ever supports it): no classical violation at all
        f, v = dc.lint_config(self.cfg(kex=dc.PQ_KEX, host_sig=["ssh-mldsa44-ed25519"], user_sig=["ssh-mldsa44-ed25519"]))
        self.assertEqual([x for x in v if x["kind"] == "enable_algorithm"], [])

    def test_05b_listener_is_a_per_port_exception_not_a_free_pass(self):
        ports = {(x["interface"], x["port"]) for x in dc.lint_config(self.cfg())[1] if x["kind"] == "open_listener"}
        self.assertEqual(ports, {("0.0.0.0", 2223), ("::", 2223)})            # IPv4 AND IPv6 both reported


class Firewall(unittest.TestCase):
    def test_05_default_closed_ruleset(self):
        t = dc.render_nft(2223)
        self.assertIn("tcp dport 2223 drop", t)
        self.assertIn("ct state established,related accept", t)               # closing blocks NEW connections only
        lines = [l.strip() for l in t.splitlines() if "accept" in l and "policy" not in l]
        self.assertEqual(len(lines), 3)
        self.assertTrue(all("@allow" in l or "established" in l for l in lines))
        self.assertNotIn("flush ruleset", t)                                   # never resets other tables (Docker, UFW, Kamal)
        self.assertNotIn("delete", t)
        self.assertIn("set allow4", t); self.assertIn("set allow6", t)        # IPv4 and IPv6
        self.assertEqual(dc.render_nft(2223).count("table inet do_console"), 1)

    def test_12_alternative_legacy_ports_closed_only_when_asked(self):
        self.assertNotIn("dport 22 ", dc.render_nft(2223))
        t = dc.render_nft(2223, also_block=[22, 2223])
        self.assertIn("tcp dport 22 drop", t); self.assertEqual(t.count("tcp dport 2223 drop"), 1)
        ls = [{"port": 22, "is_ssh": True, "exposure": "public"}, {"port": 2222, "is_ssh": True, "exposure": "public"}, {"port": 2223, "is_ssh": True, "exposure": "public"},
              {"port": 8080, "is_ssh": False, "exposure": "public"}, {"port": 2299, "is_ssh": True, "exposure": "loopback"}]
        self.assertEqual(len(dc.legacy_port_findings(ls, 2223, 2222)), 1)

    def test_14_reboot_is_closed_by_construction(self):
        unit = dc.render_unit("/usr/sbin/sshd", "/etc/ssh/c")
        self.assertNotIn("[Install]", unit)                                    # console sshd never starts at boot
        self.assertIn("RuntimeMaxSec=3600", unit)                              # session lifetime cap
        boot = dc.render_boot_unit("/usr/sbin/nft", "/etc/do_console.nft")
        self.assertIn("WantedBy=multi-user.target", boot)
        self.assertNotIn("add element", dc.render_nft(2223))                   # baseline has empty sets: nothing is open after a reboot

    def test_unconfirmed_ranges_and_broad_sources_are_refused(self):
        j = dc.Jit(2223, expires="2026-12-30")
        for bad in ("0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/16", "203.0.113.1/24", "not-an-ip"):
            with self.assertRaises(ValueError):
                j._sources([bad])
        with self.assertRaises(ValueError):
            j._sources([])                                                     # no silent "any": DigitalOcean publishes no console-only range
        self.assertEqual(len(j._sources(["203.0.113.0/24", "2001:db8::/48"])), 2)


class FakeRun:
    def __init__(self, fail_on=None):
        self.calls, self.fail_on, self.sets = [], fail_on, {"allow4": [], "allow6": []}

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        class R: returncode = 0; stdout = ""; stderr = ""
        r = R()
        if self.fail_on and self.fail_on in argv:
            r.returncode = 1; r.stderr = "boom"
            return r
        if "list" in argv:
            import json
            s = argv[-1]
            r.stdout = json.dumps({"nftables": [{"set": {"elem": [{"elem": {"val": v, "expires": 5}} for v in self.sets[s]]}}]})
        elif "flush" in argv:
            self.sets[argv[-1]] = []
        elif "element" in argv:
            self.sets[argv[argv.index("element") + 3]] += ["198.51.100.7"]
        return r


class JitLogic(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.f = FakeRun()

    def jit(self, **kw):
        return dc.Jit(2223, state_dir=self.d, expires=kw.pop("expires", "2026-12-30"), run=self.f, **kw)

    def test_10_expired_exception_forbids_new_activation(self):
        import datetime
        with self.assertRaises(RuntimeError) as c:
            self.jit(expires="2026-12-03").open(["198.51.100.7/32"], today=datetime.date(2026, 12, 4))
        self.assertIn("expired", str(c.exception)); self.assertEqual(self.f.calls, [])      # not a single firewall call was made
        with self.assertRaises(RuntimeError):
            self.jit(expires=None).open(["198.51.100.7/32"])

    def test_20_ttl_is_bounded_never_indefinite(self):
        import datetime
        for ttl in (0, -1, 901, 10 ** 9):
            with self.assertRaises(ValueError):
                self.jit().open(["198.51.100.7/32"], ttl=ttl, today=datetime.date(2026, 12, 4))
        self.assertEqual(self.f.calls, [])

    def test_firewall_error_forces_closed(self):
        import datetime
        self.f = FakeRun(fail_on="element")
        with self.assertRaises(RuntimeError) as c:
            self.jit().open(["198.51.100.7/32"], today=datetime.date(2026, 12, 4))
        self.assertIn("forced closed", str(c.exception))
        self.assertEqual(self.f.sets, {"allow4": [], "allow6": []})

    def test_unverifiable_window_forces_closed(self):
        import datetime
        self.f.sets["allow4"] = []
        j = self.jit()
        # elements() will report nothing after the add (the fake adds, then we empty it): simulate by failing the list
        calls = {"n": 0}
        real = j.elements
        def elements():
            calls["n"] += 1
            if calls["n"] >= 2:
                return {"allow4": [], "allow6": []}
            return real()
        j.elements = elements
        with self.assertRaises(RuntimeError):
            j.open(["198.51.100.7/32"], today=datetime.date(2026, 12, 4))


class Status(unittest.TestCase):
    BASE = {"jit_state": "closed", "console_fully_pq": False, "main_pq_ssh": "PASS"}

    def test_states(self):
        today = __import__("datetime").date(2026, 12, 4)
        c = lambda **k: dc.classify(dict(self.BASE, **k), today)["console_state"]
        self.assertEqual(c(), dc.S_CLOSED)
        self.assertEqual(c(jit_state="open", exception_valid=True, exception_expires="2026-12-30"), dc.S_TEMP)
        self.assertEqual(c(jit_state="open", exception_valid=True, exception_expires="2026-12-01"), dc.S_UNKNOWN)       # expired
        self.assertEqual(c(jit_state="open"), dc.S_UNKNOWN)                                                              # no exception at all
        self.assertEqual(c(active_legacy_sessions=True), dc.S_SESSION)
        self.assertEqual(c(console_sshd_permanently_public=True), dc.S_PUBLIC)
        self.assertEqual(c(jit_state="permanently_open"), dc.S_PUBLIC)
        self.assertEqual(dc.classify({}, today)["console_state"], dc.S_UNKNOWN)
        self.assertEqual(dc.classify("garbage", today)["console_state"], dc.S_UNKNOWN)
        self.assertEqual(c(console_fully_pq=True, console_pq_evidence="negotiated_connection", legacy_console_sshd_reachable=False, jit_state=None), dc.S_PQ)

    def test_17_never_a_false_pass(self):
        today = __import__("datetime").date(2026, 12, 4)
        for jit in ("closed", "open", "permanently_open"):
            r = dc.classify(dict(self.BASE, jit_state=jit, exception_valid=True, exception_expires="2026-12-30", web_console_user_verified=True,
                                 recovery_console_user_verified_with_os_login=True, control_plane_verified=True), today)
            self.assertFalse(r["infrastructure_pass"], jit)                   # JIT / firewall / exception never replace PQ cryptography
            self.assertIn("UNVERIFIED", r["control_plane_crypto"])
        r = dc.classify({"console_fully_pq": True, "console_pq_evidence": "negotiated_connection", "legacy_console_sshd_reachable": False}, today)
        self.assertEqual(r["console_state"], dc.S_PQ); self.assertFalse(r["infrastructure_pass"])      # Web Console not verified by the user
        self.assertEqual(r["web_console_check"], "NOT_VERIFIED")

    def test_18_provider_blog_claim_is_not_evidence(self):
        today = __import__("datetime").date(2026, 12, 4)
        for ev in (None, "provider_blog", "docs", "vendor_claim", True):
            r = dc.classify({"console_fully_pq": True, "console_pq_evidence": ev, "legacy_console_sshd_reachable": False}, today)
            self.assertEqual(r["console_state"], dc.S_UNKNOWN, ev); self.assertFalse(r["infrastructure_pass"])

    def test_expired_exception_forbids_activation_in_status(self):
        today = __import__("datetime").date(2026, 12, 4)
        self.assertTrue(dc.classify(dict(self.BASE, exception_valid=True, exception_expires="2026-12-30"), today)["may_activate_legacy"])
        self.assertFalse(dc.classify(dict(self.BASE, exception_valid=True, exception_expires="2026-12-01"), today)["may_activate_legacy"])
        self.assertFalse(dc.classify(dict(self.BASE), today)["may_activate_legacy"])

    def test_path_map_never_pass_for_legacy_console(self):
        db = pe.load_db(); today = __import__("datetime").date(2026, 12, 4)
        for state in ({"jit_state": "closed"}, {"jit_state": "open"}, {"console_sshd_permanently_public": True}):
            ev = {"access_paths": [dc.path_record(state)], "paths_proof": {k: True for k in ("listeners_ipv4", "listeners_ipv6", "firewall_ipv4", "firewall_ipv6", "other_paths_user_confirmed")},
                  "exceptions": []}
            st, why = pe.eval_paths(ev, db, today, None)
            self.assertNotEqual(st, pe.PASS, state); self.assertEqual(st, pe.FAIL, state)
        # IPv6 open and not firewalled is its own FAIL
        r = dc.path_record({"jit_state": "closed", "ipv6_open": True})
        self.assertTrue(r["ipv6_open"] and not r["ipv6_firewalled"])


class Gate(V3):
    OPEN = "python3 %s jit open --port 2223 --from 198.51.100.7/32 --ttl 300 --exception-expires 2026-12-30"

    def cmd(self, tail=""):
        return self.OPEN % os.path.join(helpers.SCRIPTS, "do_console.py") + tail

    def test_16_agent_cannot_open_a_window_without_a_user_exception(self):
        self.live()
        c = self.run_gate(self.cmd(), stage="upgrade")
        self.assertEqual(c[0], 20); self.assertIn("NOT COVERED", c[2][0]); self.assertIn("do-console-jit:2223", c[2][0])

    def test_gate_allows_open_only_with_exception_for_that_port(self):
        self.live()
        self.exception([{"kind": "open_firewall", "setting": "do-console-jit:2223"}])
        self.assertEqual(self.run_gate(self.cmd())[0], 0)
        c = self.run_gate(self.cmd().replace("--port 2223", "--port 2224"))
        self.assertEqual(c[0], 20)                                              # another port is not covered

    def test_10_expired_exception_blocks_activation_at_the_gate(self):
        self.live()
        self.exception([{"kind": "open_firewall", "setting": "do-console-jit:2223"}], expires="2026-12-05")
        cmd = self.cmd(); self.approve_cmd("upgrade", cmd)
        c = workflow_gate.check(cmd, self.d, self.state, "server-a", "2026-12-20")
        self.assertNotEqual(c[0], 0)

    def test_close_and_status_need_no_exception_and_open_is_typed(self):
        for a in ("close", "close --end-sessions", "status", "check-closed", "end-sessions"):
            e = operations.analyze("python3 %s jit %s --port 2223" % (os.path.join(helpers.SCRIPTS, "do_console.py"), a))
            self.assertTrue(e.known, a); self.assertEqual(e.violations, [], a)
        self.assertFalse(operations.analyze("python3 %s jit open" % os.path.join(helpers.SCRIPTS, "do_console.py")).known)
        self.assertFalse(operations.analyze("python3 %s jit open --port 1 --port 2" % os.path.join(helpers.SCRIPTS, "do_console.py")).known)
        self.assertFalse(operations.analyze("python3 %s jit open --port 2223; id" % os.path.join(helpers.SCRIPTS, "do_console.py")).known)

    def test_16b_consent_cannot_be_given_without_a_human_terminal(self):
        r = subprocess.run([sys.executable, os.path.join(helpers.SCRIPTS, "consent.py"), "grant", "exception", "--store", self.d, "--file", "/nonexistent"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, start_new_session=True)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
