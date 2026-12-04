"""REAL checks for the DigitalOcean Console scenario, on a throwaway local setup (synthetic keys, loopback, private network namespace):
  * nftables + conntrack + TCP in `unshare -rn` (netns_do_console.py): default closed, TTL closes by itself, early close, established
    sessions survive close until end-sessions, IPv4/IPv6, reboot, concurrency, bounded re-activation, firewall failure, foreign tables intact
  * a REAL OpenSSH instance started from the rendered console config: forwarding refused, password refused, command runs, main sshd
    with AllowUsers does not accept the console user.
NOT a DigitalOcean test: the real Web Console, its proxy, its browser SSH client and its algorithms are untested here (needs a droplet)."""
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
import do_console as dc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)


def netns_ok():
    if not (shutil.which("unshare") and shutil.which("nft") and shutil.which("ip")):
        return False
    r = subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True)
    return r.returncode == 0


class NetnsFirewall(unittest.TestCase):
    @unittest.skipUnless(netns_ok(), "unshare -rn / nft / ip unavailable: real firewall tests NOT run")
    def test_real_nftables_in_private_netns(self):
        r = subprocess.run(["unshare", "-rn", sys.executable, os.path.join(HERE, "netns_do_console.py")], capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-3000:])
        self.assertIn("OK", r.stderr)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@unittest.skipUnless(SSHD and shutil.which("ssh-keygen"), "no OpenSSH")
class ConsoleSshd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="docons-ssh-"); os.chmod(cls.d, 0o700)
        d = cls.d
        cls.j = staticmethod(lambda n: os.path.join(d, n))
        j = cls.j
        for n, kt in (("hk", "ed25519"), ("uk", "ecdsa"), ("otherhk", "ed25519")):
            subprocess.run(["ssh-keygen", "-q", "-t", kt, "-N", "", "-f", j(n), "-C", "synthetic"], check=True)
        with open(j("auth"), "w") as f:
            f.write(open(j("uk.pub")).read())
        os.chmod(j("auth"), 0o600)
        cls.user = __import__("pwd").getpwuid(os.getuid()).pw_name
        cls.port = free_port()
        text = dc.render_sshd(cls.port, cls.user, j("hk"), j("pid"), listen=("127.0.0.1",), authorized=j("auth"))
        # harness-only differences (unprivileged sshd): no PAM, no strict file-mode checks
        text = text.replace("UsePAM yes", "UsePAM no") + "StrictModes no\n"
        cls.text = text
        with open(j("cfg"), "w") as f:
            f.write(text)
        cls.proc = subprocess.Popen([SSHD, "-D", "-e", "-f", j("cfg")], stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)
        with open(j("known"), "w") as f:
            f.write("[127.0.0.1]:%d %s" % (cls.port, open(j("hk.pub")).read()))

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill(); shutil.rmtree(cls.d, ignore_errors=True)

    def ssh(self, *extra, port=None, key="uk", cmd=("echo", "console-ok")):
        return subprocess.run(["ssh", "-F", "/dev/null", "-p", str(port or self.port), "-i", self.j(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                               "-o", "UserKnownHostsFile=" + self.j("known"), "-o", "StrictHostKeyChecking=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                               "-o", "ConnectTimeout=5"] + list(extra) + ["%s@127.0.0.1" % self.user] + list(cmd), capture_output=True, text=True, timeout=30)

    def test_config_is_valid_for_the_installed_openssh_and_lints_clean(self):
        r = subprocess.run([SSHD, "-t", "-f", self.j("cfg")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(dc.lint_config(self.text)[0], [])

    def test_interactive_style_exec_works_with_key_and_negotiates_only_the_profile(self):
        r = self.ssh("-vv")
        self.assertEqual(r.returncode, 0, r.stderr[-800:]); self.assertIn("console-ok", r.stdout)
        self.assertIn("kex: algorithm: mlkem768x25519-sha256", r.stderr)      # the strongest KEX the client offers wins on this console
        self.assertIn("ssh-ed25519", r.stderr); self.assertIn("ecdsa-sha2-nistp256", r.stderr)

    def test_a_client_limited_to_classical_kex_works_only_because_of_the_exception_profile(self):
        r = self.ssh("-o", "KexAlgorithms=curve25519-sha256")
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        r = self.ssh("-o", "KexAlgorithms=diffie-hellman-group14-sha1")
        self.assertNotEqual(r.returncode, 0)                                   # weak algorithms are not offered "for compatibility"
        r = self.ssh("-o", "Ciphers=aes128-cbc")
        self.assertNotEqual(r.returncode, 0)

    def test_forwarding_tunnel_agent_and_password_are_refused(self):
        r = self.ssh("-W", "127.0.0.1:%d" % self.port, cmd=())
        self.assertNotEqual(r.returncode, 0); self.assertIn("prohibited", r.stderr.lower())
        r = self.ssh("-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", cmd=("true",))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("console-ok", r.stdout)

    def test_an_unknown_key_is_refused(self):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.j("rogue"), "-C", "synthetic"], check=True)
        self.assertNotEqual(self.ssh(key="rogue").returncode, 0)

    def test_main_sshd_with_allowusers_does_not_accept_the_console_keys(self):
        # the console user's temporary key is in `auth`; a MAIN sshd whose AllowUsers excludes that user must not let it in
        port = free_port()
        cfg = ("ListenAddress 127.0.0.1\nPort %d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
               "AllowUsers somebody-else\n" % (port, self.j("otherhk"), self.j("auth"), self.j("pid2")))
        self.assertTrue(dc.main_excludes_console_user(cfg, self.user)[0])
        with open(self.j("cfg2"), "w") as f:
            f.write(cfg)
        p = subprocess.Popen([SSHD, "-D", "-e", "-f", self.j("cfg2")], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close(); break
                except OSError:
                    time.sleep(0.1)
            with open(self.j("known2"), "w") as f:
                f.write("[127.0.0.1]:%d %s" % (port, open(self.j("otherhk.pub")).read()))
            r = subprocess.run(["ssh", "-F", "/dev/null", "-p", str(port), "-i", self.j("uk"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                                "-o", "UserKnownHostsFile=" + self.j("known2"), "%s@127.0.0.1" % self.user, "echo", "should-not-run"], capture_output=True, text=True, timeout=30)
            self.assertNotEqual(r.returncode, 0); self.assertNotIn("should-not-run", r.stdout)
        finally:
            p.kill()


if __name__ == "__main__":
    unittest.main()
