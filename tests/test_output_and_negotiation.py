import unittest
import helpers
from helpers import CANARY_FPR, CANARY_PRIVATE, CANARY_PUB, CANARY_TOKEN
import output_filter
import negotiated

SSHD_T = """port 22
passwordauthentication no
pubkeyauthentication yes
permitrootlogin prohibit-password
kexalgorithms mlkem768x25519-sha256,curve25519-sha256
hostkeyalgorithms ssh-ed25519
allowusers alice
allowusers bob
listenaddress 203.0.113.7:22
hostkey /etc/ssh/ssh_host_ed25519_key
authorizedkeysfile .ssh/authorized_keys
banner /etc/issue.net
somefuturekeyword whatever
"""


class FilterTests(unittest.TestCase):
    def test_allowlist_keeps_safe_facts_only(self):
        out = output_filter.run(SSHD_T)
        self.assertIn("passwordauthentication: no", out)
        self.assertIn("kexalgorithms: mlkem768x25519-sha256,curve25519-sha256", out)
        self.assertIn("allowusers: (2 entries, values not shown)", out)
        for leaked in ("alice", "bob", "203.0.113.7", "/etc/ssh/ssh_host", "somefuturekeyword", "/etc/issue.net"):
            self.assertNotIn(leaked, out)
        self.assertIn("non-allowlisted", out)

    def test_invalid_value_for_known_key_is_dropped(self):
        out = output_filter.run("passwordauthentication no; rm -rf /\nkexalgorithms a b")
        self.assertIn("[invalid-value-dropped]", out)
        self.assertNotIn("rm -rf", out)

    def test_canaries_fail_closed(self):
        for canary in (CANARY_PRIVATE, CANARY_FPR, CANARY_PUB, CANARY_TOKEN):
            with self.subTest(canary=canary[:12]):
                with self.assertRaises(output_filter.Unsafe):
                    output_filter.run("port 22\nbanner hello\n" + canary + "\n")

    def test_secret_hidden_in_allowlisted_key_is_not_echoed(self):
        # a canary smuggled as the value of an allowed key must not appear in output either way
        try:
            out = output_filter.run("banner " + CANARY_TOKEN)
        except output_filter.Unsafe:
            return
        self.assertNotIn(CANARY_TOKEN, out)


DEBUG = """debug1: Reading configuration data /home/realuser/.ssh/config
debug1: Connecting to 203.0.113.9 [203.0.113.9] port 22.
debug1: identity file /home/realuser/.ssh/id_ed25519 type 3
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
debug1: kex: server->client cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none
debug1: kex: client->server cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none
debug1: Server host key: ssh-ed25519 SHA256:CANARYfingerprint0123456789abcdefghijklmnopq
debug1: Offering public key: /home/realuser/.ssh/id_ed25519 ED25519 SHA256:CANARYfingerprint0123456789abcdefghijklmnopq explicit
debug1: Authentication succeeded (publickey).
Authenticated to server.example.com ([203.0.113.9]:22) using "publickey".
"""


class NegotiatedTests(unittest.TestCase):
    def test_extracts_negotiated_not_offered(self):
        f = negotiated.parse(DEBUG)
        self.assertEqual(f["kex"], "mlkem768x25519-sha256")
        self.assertEqual(f["host_key_algorithm"], "ssh-ed25519")
        self.assertEqual(f["auth_final_method"], "publickey")
        self.assertEqual(f["outcome"], "authenticated")
        self.assertIn("OpenSSH_9.6p1", f["remote_software"])

    def test_rendered_output_has_no_identifying_data(self):
        out = negotiated.render(negotiated.parse(DEBUG))
        for leaked in ("SHA256:", "CANARY", "203.0.113", "realuser", "id_ed25519", "server.example.com", ".ssh"):
            self.assertNotIn(leaked, out)

    def test_failure_modes(self):
        self.assertEqual(negotiated.parse("Unable to negotiate with 203.0.113.9 port 22: no matching key exchange method found.")["outcome"], "no_algorithm_overlap")
        self.assertEqual(negotiated.parse("user@203.0.113.9: Permission denied (publickey).")["outcome"], "auth_denied")
        self.assertEqual(negotiated.parse("Host key verification failed.")["outcome"], "host_key_failed")

    def test_dest_and_option_validation(self):
        for bad in ("-oProxyCommand=evil", "host;rm", "a b"):
            with self.assertRaises(SystemExit):
                negotiated.run(bad)
        with self.assertRaises(SystemExit):
            negotiated.run("server-a", options=["ProxyCommand=evil"])
        with self.assertRaises(SystemExit):
            negotiated.run("server-a", options=["StrictHostKeyChecking=no"])


LOG = """Dec  3 10:00:01 h sshd[1]: Accepted publickey for alice from 203.0.113.5 port 5000 ssh2: ED25519 SHA256:CANARYfingerprint0123456789abcdefghijklmnopq
Dec  3 10:00:02 h sshd[2]: Accepted publickey for deploy from 198.51.100.7 port 5001 ssh2
Dec  3 10:00:03 h sshd[3]: Failed password for root from 192.0.2.99 port 5002 ssh2
Dec  3 10:00:04 h sshd[4]: Unable to negotiate with 192.0.2.50 port 1: no matching key exchange method found.
"""


class ConnectionsSummaryTests(unittest.TestCase):
    def test_summary_is_anonymous(self):
        import connections_summary as cs
        out = cs.render(cs.summarize(LOG))
        self.assertIn("publickey", out)
        self.assertIn("distinct sources seen: 3", out)
        for leaked in ("alice", "deploy", "root", "203.0.113", "198.51.100", "192.0.2", "CANARY", "SHA256"):
            self.assertNotIn(leaked, out)

    def test_gate_only_allows_logs_through_summary(self):
        from safety_gate import classify
        self.assertEqual(classify("journalctl -u ssh-new --no-pager | python3 scripts/connections_summary.py").verdict, "read_only")
        for bad in ("journalctl -u ssh-new", "sudo cat /var/log/auth.log", "tail -n 50 /var/log/auth.log", "last", "who"):
            self.assertEqual(classify(bad).verdict, "forbidden", bad)


if __name__ == "__main__":
    unittest.main()
