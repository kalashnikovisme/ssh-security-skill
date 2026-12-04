"""Integration test against a REAL local sshd on 127.0.0.1 using throwaway synthetic keys.

No real servers, no real user keys. Skipped when sshd/ssh-keygen are unavailable.
Run: python3 -m unittest discover -s tests/integration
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
import helpers  # noqa: E402
import negotiated  # noqa: E402
import output_filter  # noqa: E402

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
HAVE = bool(SSHD and shutil.which("ssh") and shutil.which("ssh-keygen"))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@unittest.skipUnless(HAVE, "OpenSSH not installed")
class LocalSshd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="sshsec-test-")
        os.chmod(cls.d, 0o700)
        j = lambda n: os.path.join(cls.d, n)
        for k in ("hostkey", "userkey"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", j(k), "-C", "synthetic-test"], check=True)
        shutil.copy(j("userkey.pub"), j("authorized"))
        os.chmod(j("authorized"), 0o600)
        cls.port = free_port()
        cls.cfg_path = j("sshd_config")
        cls.write_sshd_config("")
        cls.client_cfg = j("client_config")
        with open(cls.client_cfg, "w") as f:
            f.write("Host server-a\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n"
                    "  UserKnownHostsFile %s\n  StrictHostKeyChecking yes\n  IdentityAgent none\n" % (cls.port, os.environ.get("USER") or "root", j("userkey"), j("known")))
        # pin the synthetic host key (test-only trust setup; the skill itself never touches known_hosts)
        with open(j("hostkey.pub")) as hf:
            pub = hf.read().split()
        with open(j("known"), "w") as f:
            f.write("[127.0.0.1]:%d %s %s\n" % (cls.port, pub[0], pub[1]))
        cls.proc = None
        cls.start()

    @classmethod
    def write_sshd_config(cls, extra):
        j = lambda n: os.path.join(cls.d, n)
        with open(cls.cfg_path, "w") as f:
            f.write("ListenAddress 127.0.0.1\nPort %d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\n"
                    "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\n%s\n"
                    % (cls.port, j("hostkey"), j("authorized"), j("pid"), extra))

    @classmethod
    def start(cls):
        cls.stop()
        cls.proc = subprocess.Popen([SSHD, "-D", "-e", "-f", cls.cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("test sshd did not start")

    @classmethod
    def stop(cls):
        if cls.proc:
            cls.proc.terminate(); cls.proc.wait(5); cls.proc = None

    @classmethod
    def tearDownClass(cls):
        cls.stop(); shutil.rmtree(cls.d, ignore_errors=True)

    def test_negotiated_algorithms_reported_without_leaks(self):
        facts = negotiated.run("server-a", self.client_cfg)
        out = negotiated.render(facts)
        self.assertEqual(facts["outcome"], "authenticated", out)
        self.assertEqual(facts["auth_final_method"], "publickey")
        self.assertIn("kex", facts)
        self.assertEqual(facts["host_key_algorithm"], "ssh-ed25519")
        for leaked in ("SHA256:", "127.0.0.1", self.d, "userkey", "hostkey"):
            self.assertNotIn(leaked, out)

    def test_negative_test_forbidden_kex_is_rejected_without_fallback(self):
        self.write_sshd_config("KexAlgorithms curve25519-sha256"); self.start()
        try:
            f = negotiated.run("server-a", self.client_cfg, options=["KexAlgorithms=ecdh-sha2-nistp256"])
            self.assertEqual(f["outcome"], "no_algorithm_overlap")
            self.assertEqual(f.get("mismatch_category"), "key exchange method")
            ok = negotiated.run("server-a", self.client_cfg, options=["KexAlgorithms=curve25519-sha256"])
            self.assertEqual(ok["kex"], "curve25519-sha256")
        finally:
            self.write_sshd_config(""); self.start()

    def test_negative_test_password_auth_disabled(self):
        f = negotiated.run("server-a", self.client_cfg,
                           options=["PubkeyAuthentication=no", "PreferredAuthentications=password"])
        self.assertIn(f["outcome"], ("auth_denied", "unknown"))
        self.assertNotEqual(f["outcome"], "authenticated")

    def test_effective_config_filter_on_real_sshd(self):
        p = subprocess.run([SSHD, "-T", "-f", self.cfg_path], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = output_filter.run(p.stdout)
        self.assertIn("passwordauthentication: no", out)
        self.assertNotIn(self.d, out)
        self.assertNotIn("127.0.0.1", out)

    def test_invalid_config_is_caught_by_validation(self):
        bad = os.path.join(self.d, "bad_config")
        with open(bad, "w") as bf:
            bf.write("KexAlgorithms not-a-real-algorithm\n")
        p = subprocess.run([SSHD, "-t", "-f", bad], capture_output=True)
        self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
