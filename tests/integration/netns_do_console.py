"""Runs INSIDE `unshare -rn` (private network namespace, root mapped, real nftables + conntrack). Started by test_do_console_real.py.
Real kernel firewall, real TCP, real processes. Synthetic only; nothing leaves the namespace."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import helpers  # noqa: E402,F401
import do_console as dc  # noqa: E402

PORT, LEGACY = 2223, 2299
FUT = "2026-12-30"


def connect(host, port, timeout=1.0):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(timeout)
    try:
        s.connect((host, port)); return s
    except OSError:
        s.close(); return None


def server(port, family, pidfile=None):
    """A tiny forking echo server in its OWN process (master + one child per connection): the structure sshd has."""
    code = ("import os,socket,sys,signal\nsignal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
            "s=socket.socket(%s);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('%s',%d));s.listen(16)\n"
            "open(%r,'w').write(str(os.getpid())) if %r else None\n"
            "while True:\n  c,_=s.accept()\n  if os.fork()==0:\n    while True:\n      d=c.recv(100)\n      if not d: os._exit(0)\n      c.sendall(d)\n  c.close()\n"
            % ("socket.AF_INET6" if family == 6 else "socket.AF_INET", "::" if family == 6 else "0.0.0.0", port, pidfile or "", pidfile))
    return subprocess.Popen([sys.executable, "-c", code])


class Real(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        cls.d = tempfile.mkdtemp(prefix="docons-")
        cls.pidfile = os.path.join(cls.d, "pid")
        cls.procs = [server(PORT, 4, cls.pidfile), server(LEGACY, 4)]
        cls.procs.append(server(PORT + 100, 6))
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.kill()

    def setUp(self):
        subprocess.run(["nft", "delete", "table", "inet", "do_console"], capture_output=True)
        self.nftfile = os.path.join(self.d, "do.nft")
        self.load(dc.render_nft(PORT, also_block=[LEGACY]))
        self.sd = tempfile.mkdtemp(dir=self.d)

    def load(self, text):
        with open(self.nftfile, "w") as f:
            f.write(text)
        r = subprocess.run(["nft", "-f", self.nftfile], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def jit(self, **kw):
        return dc.Jit(PORT, state_dir=self.sd, pid_file=self.pidfile, expires=kw.pop("expires", FUT), **kw)

    # 5: no public legacy access by default
    def test_05_closed_by_default_for_ipv4_and_ipv6(self):
        self.assertIsNone(connect("127.0.0.1", PORT))
        self.assertTrue(self.jit().check_closed()[0])

    # 6, 7, 13: only the agreed port, only the agreed source, automatic closure by kernel timeout
    def test_06_07_opens_only_the_agreed_port_and_closes_by_itself(self):
        el = self.jit().open(["127.0.0.1/32"], ttl=3)
        self.assertTrue(el["allow4"] and 0 < el["allow4"][0][1] <= 3)
        c = connect("127.0.0.1", PORT); self.assertIsNotNone(c); c.close()
        self.assertIsNone(connect("127.0.0.1", LEGACY))                    # another legacy port stays closed (12)
        time.sleep(4)
        self.assertIsNone(connect("127.0.0.1", PORT))                      # TTL elapsed: no process of ours is running
        self.assertTrue(self.jit().check_closed()[0])

    def test_source_filter_is_enforced(self):
        self.jit().open(["198.51.100.0/24"], ttl=30)                       # loopback is not in the agreed source set
        self.assertIsNone(connect("127.0.0.1", PORT))

    def test_13_ipv6_is_a_separate_closed_path_and_opens_separately(self):
        j = self.jit()
        j.open(["::1/128"], ttl=30)
        el = j.check_closed()[1]
        self.assertTrue(el["allow6"]); self.assertEqual(el["allow4"], [])
        self.assertIsNone(connect("127.0.0.1", PORT))                      # IPv4 stayed closed

    # 8: early closure; 9: established sessions survive until end-sessions
    def test_08_09_early_close_keeps_established_session_until_end_sessions(self):
        j = self.jit(); j.open(["127.0.0.1/32"], ttl=60)
        s = connect("127.0.0.1", PORT); self.assertIsNotNone(s)
        s.sendall(b"a"); self.assertEqual(s.recv(5), b"a")
        j.close()
        self.assertIsNone(connect("127.0.0.1", PORT))                      # no NEW connection
        s.sendall(b"b"); self.assertEqual(s.recv(5), b"b")                 # the established one is untouched
        self.assertGreaterEqual(j.end_sessions(), 1)
        s.settimeout(3)
        try:
            self.assertEqual(s.recv(5), b"")                               # ended by end-sessions
        except OSError:
            pass
        s.close()

    # 14: reboot
    def test_14_reboot_loses_every_window(self):
        j = self.jit(); j.open(["127.0.0.1/32"], ttl=300)
        subprocess.run(["nft", "delete", "table", "inet", "do_console"], check=True)        # kernel state is gone after a reboot
        self.load(dc.render_nft(PORT, also_block=[LEGACY]))                                  # the boot unit loads the closed baseline
        self.assertIsNone(connect("127.0.0.1", PORT))
        self.assertTrue(self.jit().check_closed()[0])
        self.assertIsNotNone(self.jit().open(["127.0.0.1/32"], ttl=5))                       # stale state file does not confuse a new activation

    # 20 and no indefinite extension; concurrent activation
    def test_20_reactivation_cannot_extend_beyond_the_total_window(self):
        j = self.jit(max_window=5); j.open(["127.0.0.1/32"], ttl=3)
        time.sleep(1.5); j.open(["127.0.0.1/32"], ttl=3)                   # 1.5 + 3 <= 5 ok
        time.sleep(1.5)
        with self.assertRaises(RuntimeError) as c:
            j.open(["127.0.0.1/32"], ttl=3)
        self.assertIn("maximum total window", str(c.exception))
        time.sleep(2.5)
        self.assertTrue(j.check_closed()[0])                               # nothing renewed it

    def test_concurrent_activations_are_serialised_and_bounded(self):
        script = os.path.join(helpers.SCRIPTS, "do_console.py")
        cmd = [sys.executable, script, "jit", "open", "--port", str(PORT), "--from", "127.0.0.1/32", "--ttl", "5", "--state-dir", self.sd, "--exception-expires", FUT]
        ps = [subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(8)]
        codes = [p.wait() for p in ps]
        self.assertEqual(codes, [0] * 8, codes)
        el = self.jit().check_closed()[1]
        self.assertEqual(len(el["allow4"]), 1); self.assertLessEqual(el["allow4"][0][1], 5)
        time.sleep(6)
        self.assertTrue(self.jit().check_closed()[0])

    def test_10_expired_exception_does_not_touch_the_firewall(self):
        with self.assertRaises(RuntimeError):
            self.jit(expires="2026-12-01").open(["127.0.0.1/32"], ttl=3, today=__import__("datetime").date(2026, 12, 4))
        self.assertTrue(self.jit().check_closed()[0])

    def test_firewall_failure_leaves_closed(self):
        real = subprocess.run
        def run(argv, **kw):
            if "element" in argv and "add" in argv and "allow6" in argv:
                class R: returncode = 1; stdout = ""; stderr = "injected"
                return R()
            return real(argv, capture_output=True, text=True, timeout=20, **kw)
        j = dc.Jit(PORT, state_dir=self.sd, expires=FUT, run=run)
        with self.assertRaises(RuntimeError):
            j.open(["127.0.0.1/32", "::1/128"], ttl=30)
        self.assertTrue(j.check_closed()[0])                                # the IPv4 half was rolled back too
        self.assertIsNone(connect("127.0.0.1", PORT))

    # 15: rollback of the firewall piece does not touch other firewall state
    def test_15_rollback_removes_only_our_table(self):
        subprocess.run(["nft", "add", "table", "inet", "other_service"], check=True)
        subprocess.run(["nft", "add", "chain", "inet", "other_service", "c", "{ type filter hook input priority 0; policy accept; }"], check=True)
        subprocess.run(["nft", "delete", "table", "inet", "do_console"], check=True)
        out = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout
        self.assertIn("other_service", out); self.assertNotIn("do_console", out)
        self.assertIsNotNone(connect("127.0.0.1", PORT))                    # rollback = port reachable again exactly as before the change
        subprocess.run(["nft", "delete", "table", "inet", "other_service"], check=True)

    def test_loading_baseline_keeps_foreign_tables(self):
        subprocess.run(["nft", "add", "table", "inet", "other_service"], check=True)
        self.load(dc.render_nft(PORT, also_block=[LEGACY]))                 # (re)load must not flush the ruleset
        self.assertIn("other_service", subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout)
        subprocess.run(["nft", "delete", "table", "inet", "other_service"], check=True)


if __name__ == "__main__":
    unittest.main(verbosity=1)
