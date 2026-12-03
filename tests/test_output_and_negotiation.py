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
        self.assertEqual(f["server_host_key_type"], "ssh-ed25519")
        self.assertEqual(f["auth_method"], "publickey")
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


if __name__ == "__main__":
    unittest.main()
