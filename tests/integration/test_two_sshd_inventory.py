"""REAL inventory with TWO sshd on loopback (synthetic keys): an old classical one on an unexpected port and a new PQ-only one.

The audit of the PQ instance must not vouch for the classical one; the classical one must be FOUND without being told its port,
its unit name, its config or its process name."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import helpers  # noqa: E402,F401
import evidence  # noqa: E402
import inventory  # noqa: E402
import policy_engine as pe  # noqa: E402

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
KEX, SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"
q = lambda w: subprocess.run(["ssh", "-Q", w], capture_output=True, text=True).stdout.split()
HAVE = bool(SSHD and shutil.which("ssh-keygen") and shutil.which("ssh-keyscan") and shutil.which("ss") and KEX in q("kex") and SIG in q("sig"))
TODAY = "2026-12-04"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@unittest.skipUnless(HAVE, "needs OpenSSH with ML-KEM + ssh-mldsa44-ed25519, ssh-keyscan and ss")
class TwoSshd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="sshsec-two-"); os.chmod(cls.d, 0o700)
        j = lambda n: os.path.join(cls.d, n)
        cls.j = staticmethod(j)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", j("host_old")], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", SIG, "-N", "", "-f", j("host_pq")], check=True)
        cls.p_old, cls.p_pq = free_port(), free_port()
        base = "ListenAddress 127.0.0.1\nPidFile %s\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n"
        open(j("old_config"), "w").write("Port %d\nHostKey %s\n" % (cls.p_old, j("host_old")) + base % j("old.pid"))
        open(j("pq_config"), "w").write("Port %d\nHostKey %s\nKexAlgorithms %s\nHostKeyAlgorithms %s\nPubkeyAcceptedAlgorithms %s\n" % (cls.p_pq, j("host_pq"), KEX, SIG, SIG) + base % j("pq.pid"))
        cls.procs = [subprocess.Popen([SSHD, "-D", "-e", "-f", j(c)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for c in ("old_config", "pq_config")]
        for port in (cls.p_old, cls.p_pq):
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close(); break
                except OSError:
                    time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.terminate(); p.wait()
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_inventory_finds_both_and_tells_them_apart(self):
        ls, err = inventory.ssh_listeners()
        self.assertIsNone(err)
        by = {l["port"]: l for l in ls}
        self.assertTrue(by[self.p_old]["is_ssh"]); self.assertTrue(by[self.p_pq]["is_ssh"])
        self.assertEqual(by[self.p_old]["product"], "OpenSSH")
        self.assertIs(by[self.p_old]["classical_kex_accepted"], True)         # the old one completes a classical key exchange
        self.assertIs(by[self.p_pq]["classical_kex_accepted"], False)         # the PQ one refuses it
        self.assertEqual(by[self.p_old]["exposure"], "loopback")

    def test_audit_of_the_pq_instance_does_not_vouch_for_the_classical_one(self):
        st = os.path.join(self.d, "store")
        evidence.Ledger(st, "consents").append({"kind": "node_binding", "granted_on": TODAY, "expires_on": "2026-12-30",
                                                "payload": {"server": "server-a", "node": evidence.node_id(st)}})
        for n in ("firewall_ipv4_verified", "firewall_ipv6_verified", "other_paths_confirmed"):
            evidence.Ledger(st, "consents").append({"kind": "attestation", "granted_on": TODAY, "expires_on": "2026-12-30", "payload": {"name": n, "server": "server-a"}})
        b = evidence.collect_sshd(st, "server-a", sshd_config=self.j("pq_config"))     # ONLY the new instance is audited
        self.assertEqual(b["status"], "OK", b["limitations"])
        evidence.collect_listeners(st, "server-a")
        ev, trusted, tr = evidence.assemble(st, "server-a", TODAY)
        by = {p["name"]: p for p in ev["access_paths"]}
        mine = [p for p in ev["access_paths"] if p["instance"] == b["scope"]["instance"]]
        self.assertEqual(len(mine), 1); self.assertIs(mine[0]["classical"], False)
        old = by["listener-127_0_0_1-%d" % self.p_old]
        self.assertIs(old["classical"], True); self.assertIsNone(old["instance"])
        status, why = pe.eval_paths(ev, pe.load_db(), pe.parse_day(TODAY), None)
        self.assertEqual(status, pe.FAIL, why)
        self.assertIn(str(self.p_old), why)

    def test_a_changed_config_after_the_audit_invalidates_the_instance_record(self):
        st = os.path.join(self.d, "store2")
        evidence.Ledger(st, "consents").append({"kind": "node_binding", "granted_on": TODAY, "expires_on": "2026-12-30",
                                                "payload": {"server": "server-a", "node": evidence.node_id(st)}})
        cfg = self.j("pq_copy"); shutil.copy(self.j("pq_config"), cfg)
        evidence.collect_sshd(st, "server-a", sshd_config=cfg)
        ev, _, _ = evidence.assemble(st, "server-a", TODAY); self.assertIn("offered", ev)
        open(cfg, "a").write("# changed\n")
        ev, _, _ = evidence.assemble(st, "server-a", TODAY); self.assertNotIn("offered", ev)


if __name__ == "__main__":
    unittest.main()
