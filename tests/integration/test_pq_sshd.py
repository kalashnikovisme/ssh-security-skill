"""REAL integration test: isolated sshd on 127.0.0.1 with ML-KEM KEX and ssh-mldsa44-ed25519 host AND user keys.

Throwaway synthetic keys only; no mocks of the cryptography. Skipped (never reported as passed) when the installed
OpenSSH lacks ML-KEM or ssh-mldsa44-ed25519. Run: python3 -m unittest discover -s tests/integration
"""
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
import negotiated  # noqa: E402
import policy_engine as pe  # noqa: E402

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
KEX, SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"


def q(what):
    try:
        return subprocess.run(["ssh", "-Q", what], capture_output=True, text=True).stdout.split()
    except OSError:
        return []


HAVE = bool(SSHD and shutil.which("ssh-keygen") and KEX in q("kex") and SIG in q("sig"))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@unittest.skipUnless(HAVE, "installed OpenSSH has no ML-KEM + ssh-mldsa44-ed25519: integration NOT run")
class PqSshd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="sshsec-pq-"); os.chmod(cls.d, 0o700)
        cls.j = staticmethod(lambda n, d=cls.d: os.path.join(d, n))
        j = cls.j
        for name, t in (("hostpq", SIG), ("userpq", SIG), ("usered", "ed25519")):
            subprocess.run(["ssh-keygen", "-q", "-t", t, "-N", "", "-f", j(name), "-C", "synthetic-test"], check=True)
        with open(j("auth"), "w") as f:
            f.write(open(j("userpq.pub")).read() + open(j("usered.pub")).read())
        os.chmod(j("auth"), 0o600)
        cls.port = free_port()
        with open(j("sshd_config"), "w") as f:
            f.write("ListenAddress 127.0.0.1\nPort %d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nPasswordAuthentication no\n"
                    "KbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nKexAlgorithms %s\nHostKeyAlgorithms %s\n"
                    "PubkeyAcceptedAlgorithms %s\n" % (cls.port, j("hostpq"), j("auth"), j("pid"), KEX, SIG, SIG))
        pub = open(j("hostpq.pub")).read().split()
        with open(j("known"), "w") as f:
            f.write("[127.0.0.1]:%d %s %s\n" % (cls.port, pub[0], pub[1]))
        cls.proc = subprocess.Popen([SSHD, "-D", "-e", "-f", j("sshd_config")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)
        cls.cfg(["userpq"])

    @classmethod
    def cfg(cls, keys, name="client_config", extra=""):
        path = cls.j(name)
        with open(path, "w") as f:
            f.write("Host server-a\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentitiesOnly yes\n  UserKnownHostsFile %s\n"
                    "  StrictHostKeyChecking yes\n  IdentityAgent none\n%s%s" % (
                        cls.port, os.environ.get("USER") or "root", cls.j("known"),
                        "".join("  IdentityFile %s\n" % cls.j(k) for k in keys), extra))
        return path

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate(); cls.proc.wait(5); shutil.rmtree(cls.d, ignore_errors=True)

    def test_real_pq_connection_is_proven_and_passes_policy(self):
        facts = negotiated.run("server-a", self.cfg(["userpq"]))
        self.assertEqual(facts["outcome"], "authenticated", facts)
        self.assertEqual(facts["kex"], KEX)
        self.assertEqual(facts["host_key_algorithm"], SIG)
        stages = [x for x in facts["auth_stages"] if x["signature_performed"]]
        self.assertEqual([x["sig_algorithm"] for x in stages], [SIG])      # the PERFORMED signature, not the key type
        self.assertEqual(facts["auth_final_method"], "publickey")
        self.assertFalse(facts["mux_reused"]); self.assertTrue(facts["mux_disabled"]); self.assertEqual(facts["ssh_exit_status"], 0)
        out = negotiated.render(facts)
        for leaked in ("SHA256:", "127.0.0.1", self.d, "userpq"):
            self.assertNotIn(leaked, out)
        c, lim = negotiated.to_evidence(facts)
        self.assertEqual(lim, [])
        r = pe.evaluate({"schema": 3, "server": "server-a", "environment": "test", "connection": c, "sources_checked": "2026-12-04"}, "2026-12-04", trusted=True)
        rows = {x[0]: x[3] for x in r["matrix"]}
        for k in ("PQ Key Exchange", "PQ Host Authentication", "PQ User Authentication", "Symmetric Encryption", "Integrity Protection"):
            self.assertEqual(rows[k], "PASS", k)
        self.assertNotEqual(r["security_status"], "PASS")  # other rows (paths, software, recovery...) have no evidence

    def test_classical_user_key_is_rejected_by_pq_only_server(self):
        facts = negotiated.run("server-a", self.cfg(["usered"], "c2"))
        self.assertNotEqual(facts["outcome"], "authenticated")

    def test_classical_kex_gets_no_fallback(self):
        f = negotiated.run("server-a", self.cfg(["userpq"], "c3"), options=["KexAlgorithms=curve25519-sha256"])
        self.assertEqual(f["outcome"], "no_algorithm_overlap")

    def test_classical_hostkey_only_client_gets_no_fallback(self):
        f = negotiated.run("server-a", self.cfg(["userpq"], "c4"), options=["HostKeyAlgorithms=ssh-ed25519"])
        self.assertEqual(f["outcome"], "no_algorithm_overlap")

    def test_existing_controlmaster_is_never_reused(self):
        # a classical master is not needed for the proof: negotiated.py always passes ControlMaster=no/ControlPath=none,
        # so even a ControlPath configured in the user's config cannot make it reuse a session.
        cfg = self.cfg(["userpq"], "c5", "  ControlMaster auto\n  ControlPath %s\n  ControlPersist 60\n" % self.j("mux-%C"))
        f = negotiated.run("server-a", cfg)
        self.assertEqual(f["outcome"], "authenticated"); self.assertFalse(f["mux_reused"])
        self.assertEqual(f["kex"], KEX)
        self.assertFalse([n for n in os.listdir(self.d) if n.startswith("mux-")])

    def test_collector_records_real_connection_in_verified_store(self):
        import evidence
        st = os.path.join(self.d, "store")
        b = evidence.collect_connection(st, "server-a", "server-a", "primary", self.cfg(["userpq"], "c7"))
        self.assertEqual(b["status"], "OK", b["limitations"])
        for k in ("id", "check", "source", "executed_at", "scope", "tool_version", "result", "status", "expires_at", "limitations"):
            self.assertIn(k, b)
        evidence.Ledger(st, "consents").append({"kind": "node_binding", "granted_on": "2026-12-04", "expires_on": "2026-12-30",
                                                "payload": {"server": "server-a", "node": evidence.node_id(st)}})
        evidence.Ledger(st, "consents").append({"kind": "attestation", "granted_on": "2026-12-04", "expires_on": "2026-12-30",
                                                "payload": {"name": "environment", "server": "server-a", "value": "test"}})
        ev, trusted, tr = evidence.assemble(st, "server-a", "2026-12-04")
        self.assertTrue(trusted)
        r = pe.evaluate(ev, "2026-12-04", trusted=trusted, ledger=tr)
        self.assertEqual({x[0]: x[3] for x in r["matrix"]}["PQ User Authentication"], "PASS")
        self.assertNotEqual(r["security_status"], "PASS")                      # everything else is unproven -> honest UNKNOWN
        for leaked in ("SHA256:", "127.0.0.1", "userpq"):
            self.assertNotIn(leaked, open(os.path.join(st, "evidence.jsonl")).read())

    def test_hostkey_mismatch_is_blocked(self):
        subprocess.run(["ssh-keygen", "-q", "-t", SIG, "-N", "", "-f", self.j("other")], check=True)
        pub = open(self.j("other.pub")).read().split()
        with open(self.j("known"), "r") as f:
            good = f.read()
        try:
            with open(self.j("known"), "w") as f:
                f.write("[127.0.0.1]:%d %s %s\n" % (self.port, pub[0], pub[1]))
            f = negotiated.run("server-a", self.cfg(["userpq"], "c6"))
            self.assertEqual(f["outcome"], "host_key_failed")
            c, _ = negotiated.to_evidence(f)
            r = pe.evaluate({"schema": 3, "server": "server-a", "environment": "test", "connection": dict(c, outcome="host_key_failed"),
                             "sources_checked": "2026-12-04"}, "2026-12-04", trusted=True)
            self.assertEqual(r["matrix"][1][3], "BLOCKED")
        finally:
            with open(self.j("known"), "w") as f:
                f.write(good)


if __name__ == "__main__":
    unittest.main()
