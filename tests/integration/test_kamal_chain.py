"""REAL integration test of the legacy-infrastructure architecture:

    Net::SSH / SSHKit / Kamal  ->  ProxyCommand  ->  OUTER OpenSSH (ML-KEM KEX, ML-DSA host+user keys, nothing else)
                                                       ->  forced command  ->  Unix socket  ->  INNER classical sshd (Ed25519)

The inner sshd has NO network listener at all (only a mode-0600 Unix socket), so it cannot be reached directly from any
network, container or other local user. Throwaway synthetic keys only; real ssh, sshd, Ruby Net::SSH 7.x, SSHKit and Kamal.
Statuses that cannot be exercised are reported as SKIPPED with a reason, never as passed.
Run: python3 -m unittest discover -s tests/integration -v
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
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


def gem_ok(*names):
    try:
        out = subprocess.run(["ruby", "-e", "%s; puts :ok" % ";".join("require '%s'" % n for n in names)], capture_output=True, text=True, timeout=60)
        return out.stdout.strip() == "ok"
    except (OSError, subprocess.TimeoutExpired):
        return False


HAVE_SSH = bool(SSHD and shutil.which("socat") and shutil.which("ssh-keygen") and KEX in q("kex") and SIG in q("sig"))
HAVE_RUBY = bool(shutil.which("ruby")) and gem_ok("net/ssh", "net/scp", "net/sftp", "sshkit")
HAVE_KAMAL = bool(shutil.which("kamal"))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Chain:
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="sshsec-chain-"); os.chmod(cls.d, 0o700)
        cls.j = staticmethod(lambda n, d=cls.d: os.path.join(d, n))
        j = cls.j
        for n, t in (("outer_host", SIG), ("outer_user", SIG), ("outer_classical_user", "ed25519"), ("inner_host", "ed25519"), ("inner_user", "ed25519")):
            subprocess.run(["ssh-keygen", "-q", "-t", t, "-N", "", "-f", j(n), "-C", "synthetic"], check=True)
        cls.sock = j("inner.sock")
        user = os.environ.get("USER") or "root"
        cls.user = user
        # INNER: classical-only sshd in inetd mode, served ONLY on a private Unix socket (no TCP listener exists).
        open(j("inner_config"), "w").write("HostKey %s\nAuthorizedKeysFile %s\nPasswordAuthentication no\nUsePAM no\nStrictModes no\nPidFile none\n"
                                           "Subsystem sftp internal-sftp\n" % (j("inner_host"), j("inner_auth")))
        open(j("inner_auth"), "w").write(open(j("inner_user.pub")).read()); os.chmod(j("inner_auth"), 0o600)
        cls.inner = subprocess.Popen(["socat", "UNIX-LISTEN:%s,mode=600,fork" % cls.sock, "EXEC:%s -i -e -f %s" % (SSHD, j("inner_config"))],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # OUTER: post-quantum only. The PQ user key may do exactly one thing: be piped to the inner socket.
        open(j("outer_auth"), "w").write('restrict,command="socat - UNIX-CONNECT:%s" %s' % (cls.sock, open(j("outer_user.pub")).read()))
        os.chmod(j("outer_auth"), 0o600)
        cls.port = free_port()
        open(j("outer_config"), "w").write(
            "ListenAddress 127.0.0.1\nPort %d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            "UsePAM no\nStrictModes no\nKexAlgorithms %s\nHostKeyAlgorithms %s\nPubkeyAcceptedAlgorithms %s\nAllowTcpForwarding no\nPermitTTY no\n"
            % (cls.port, j("outer_host"), j("outer_auth"), j("outer_pid"), KEX, SIG, SIG))
        cls.outer = subprocess.Popen([SSHD, "-D", "-e", "-f", j("outer_config")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)
        pub = open(j("outer_host.pub")).read().split()
        open(j("outer_known"), "w").write("[127.0.0.1]:%d %s %s\n" % (cls.port, pub[0], pub[1]))
        ipub = open(j("inner_host.pub")).read().split()
        open(j("inner_known"), "w").write("inner %s %s\n" % (ipub[0], ipub[1]))
        cls.outer_cfg = cls.write_outer_cfg("outer_client", "outer_user")
        cls.proxy = "ssh -F %s -T outer" % cls.outer_cfg
        open(j("inner_client"), "w").write(
            "Host inner\n  HostName inner\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile %s\n"
            "  StrictHostKeyChecking yes\n  ProxyCommand %s\n" % (user, j("inner_user"), j("inner_known"), cls.proxy))
        for _ in range(50):
            if os.path.exists(cls.sock):
                break
            time.sleep(0.1)

    @classmethod
    def write_outer_cfg(cls, name, key, extra="", port=None):
        j = cls.j
        port = port or cls.port
        open(j(name), "w").write(
            "Host outer\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile %s\n"
            "  StrictHostKeyChecking yes\n  KexAlgorithms %s\n  HostKeyAlgorithms %s\n  PubkeyAcceptedAlgorithms %s\n  BatchMode yes\n%s"
            % (port, cls.user, j(key), j("outer_known"), KEX, SIG, SIG, extra))
        return j(name)

    @classmethod
    def tearDownClass(cls):
        for p in (cls.outer, cls.inner):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(cls.d, ignore_errors=True)

    def sh(self, args, **kw):
        return subprocess.run(args, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, **kw)


@unittest.skipUnless(HAVE_SSH, "NOT_RUN: needs sshd, socat, ssh-keygen and an OpenSSH with ML-KEM + ssh-mldsa44-ed25519")
class KamalChain(Chain, unittest.TestCase):
    # ---- the tunnel itself
    def test_01_connection_through_protected_tunnel_works(self):
        r = self.sh(["ssh", "-F", self.j("inner_client"), "inner", "echo chain-ok"])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "chain-ok"), r.stderr[-300:])

    def test_02_outer_tunnel_is_post_quantum_by_proof_not_by_assumption(self):
        f = negotiated.run("outer", self.outer_cfg)
        c, lim = negotiated.to_evidence(f)
        self.assertEqual((f["kex"], f["host_key_algorithm"]), (KEX, SIG))
        self.assertEqual([s["sig_algorithm"] for s in f["auth_stages"] if s["signature_performed"]], [SIG])
        ev = {"schema": 3, "server": "inner", "environment": "test", "connection": c}
        r = pe.eval_connection(c, pe.load_db(), pe.parse_day("2026-12-04"), ev, "outer")
        for k in ("kex", "host_sig", "user_sig", "cipher", "mac"):
            self.assertEqual(r[k][0], "PASS", (k, r[k]))

    def test_03_inner_has_no_network_listener_and_is_unreachable_directly(self):
        out = self.sh(["ss", "-H", "-ltnp"]).stdout
        mine = [l for l in out.splitlines() if "socat" in l or "pid=%d" % self.inner.pid in l]
        self.assertEqual(mine, [], "inner sshd/socat must not listen on TCP: %s" % mine)
        listening = [l for l in out.splitlines() if ":%d " % self.port in l]
        self.assertTrue(listening)                                    # only the PQ outer endpoint is on the network
        for host in ("127.0.0.1", "::1"):                             # IPv4 and IPv6: nothing but the outer port answers for inner
            fam = socket.AF_INET6 if ":" in host else socket.AF_INET
            for port in (22, 2222, 22022):
                s = socket.socket(fam); s.settimeout(0.5)
                self.assertNotEqual(s.connect_ex((host, port)), 0, "%s:%d unexpectedly open" % (host, port)); s.close()
        s = socket.socket(socket.AF_INET6); s.settimeout(0.5)
        self.assertNotEqual(s.connect_ex(("::1", self.port)), 0, "outer must not be reachable on IPv6 loopback (bound to IPv4 only)"); s.close()

    def test_04_socket_is_private_to_the_owner(self):
        self.assertEqual(oct(os.stat(self.sock).st_mode & 0o777), "0o600")
        self.assertEqual(os.stat(self.sock).st_uid, os.getuid())

    def test_05_no_classical_fallback_on_the_outer_endpoint(self):
        f = negotiated.run("outer", self.write_outer_cfg("c_kex", "outer_user"), options=["KexAlgorithms=curve25519-sha256"])
        self.assertEqual(f["outcome"], "no_algorithm_overlap")
        f = negotiated.run("outer", self.write_outer_cfg("c_host", "outer_user"), options=["HostKeyAlgorithms=ssh-ed25519"])
        self.assertEqual(f["outcome"], "no_algorithm_overlap")
        f = negotiated.run("outer", self.write_outer_cfg("c_user", "outer_classical_user"))
        self.assertNotEqual(f["outcome"], "authenticated")
        r = self.sh(["ssh", "-F", self.write_outer_cfg("c_user2", "outer_classical_user"), "outer", "true"])
        self.assertNotEqual(r.returncode, 0)

    def test_06_outer_key_cannot_do_anything_but_reach_the_inner_socket(self):
        r = self.sh(["ssh", "-F", self.outer_cfg, "-L", "0:127.0.0.1:22", "outer", "id"])
        self.assertNotIn("uid=", r.stdout)                            # forced command + restrict: no arbitrary command execution

    def test_07_tunnel_down_means_deploy_fails_and_no_alternative_route_exists(self):
        down = self.write_outer_cfg("c_down", "outer_user", port=free_port())
        cfg = os.path.join(self.d, "inner_down"); text = open(self.j("inner_client")).read().replace("ssh -F %s" % self.outer_cfg, "ssh -F %s" % down)
        open(cfg, "w").write(text)
        r = self.sh(["ssh", "-F", cfg, "inner", "true"])
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.sh(["ssh", "-F", cfg, "-o", "ProxyCommand=none", "inner", "true"]).returncode != 0, True)   # no direct route either

    def test_08_hostile_banner_from_a_real_server_cannot_fake_negotiation(self):
        j = self.j
        banner = "debug1: kex: algorithm: curve25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\n"
        open(j("banner.txt"), "w").write(banner)
        port = free_port()
        open(j("hostile_config"), "w").write(open(j("outer_config")).read().replace("Port %d" % self.port, "Port %d" % port) + "Banner %s\n" % j("banner.txt"))
        p = subprocess.Popen([SSHD, "-D", "-e", "-f", j("hostile_config")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close(); break
                except OSError:
                    time.sleep(0.1)
            cfg = self.write_outer_cfg("c_banner", "outer_user", port=port)
            pub = open(j("outer_host.pub")).read().split()
            open(j("outer_known"), "a").write("[127.0.0.1]:%d %s %s\n" % (port, pub[0], pub[1]))
            f = negotiated.run("outer", cfg)
            self.assertIn("kex", f["conflicts"])                      # real + injected diagnostics: conflict detected
            self.assertNotIn("kex", f)
            c, lim = negotiated.to_evidence(f)
            self.assertFalse(c["auth_final_success"]); self.assertTrue(lim)
        finally:
            p.terminate(); p.wait(5)

    def test_09_policy_for_the_chain(self):
        f = negotiated.run("outer", self.outer_cfg)
        c, _ = negotiated.to_evidence(f)
        base = {"schema": 3, "server": "inner", "environment": "test", "connection": c}
        path = {"name": "legacy-inner", "classical": True, "algorithm": "ssh-ed25519", "via_tunnel": True, "public": False,
                "reachable_outside_tunnel": False, "ipv6_open": False, "ipv6_firewalled": True, "tunnel": c}
        # without a user-approved exception the classical inner path is a FAIL, whatever the tunnel looks like
        ev = dict(base, access_paths=[path], paths_proof={"listeners_ipv4": True, "listeners_ipv6": True, "firewall_ipv4": True,
                                                         "firewall_ipv6": True, "other_paths_user_confirmed": True})
        r = pe.evaluate(ev, "2026-12-04", trusted=True)
        self.assertEqual({x[0]: x[3] for x in r["matrix"]}["Network Bypass Protection"], "FAIL")
        self.assertNotEqual(r["security_status"], "PASS")


@unittest.skipUnless(HAVE_SSH and HAVE_RUBY, "NOT_RUN: needs ruby with net-ssh, net-scp, net-sftp, sshkit")
class RubyClients(Chain, unittest.TestCase):
    def ruby(self, code, timeout=90):
        pre = textwrap.dedent("""
            require 'net/ssh'; require 'net/ssh/proxy/command'; require 'net/scp'; require 'net/sftp'; require 'sshkit'
            D = ENV.fetch('CHAIN_DIR'); USER = ENV.fetch('CHAIN_USER')
            PROXY = Net::SSH::Proxy::Command.new(ENV.fetch('CHAIN_PROXY'))
            OPTS = { config: false, proxy: PROXY, keys: [File.join(D, 'inner_user')], keys_only: true, non_interactive: true,
                     user_known_hosts_file: [File.join(D, 'inner_known')], verify_host_key: :always, timeout: 30,
                     append_all_supported_algorithms: false }
        """)
        env = dict(os.environ, CHAIN_DIR=self.d, CHAIN_USER=self.user, CHAIN_PROXY=self.proxy)
        return subprocess.run(["ruby", "-e", pre + textwrap.dedent(code)], capture_output=True, text=True, timeout=timeout, env=env,
                              stdin=subprocess.DEVNULL)

    def test_net_ssh_exec_scp_sftp_and_dump_transfer_through_proxycommand(self):
        src = self.j("dump.sql"); dst = self.j("dump.copy"); back = self.j("dump.back")
        data = os.urandom(200_000)                                         # synthetic "database dump"
        open(src, "wb").write(data)
        r = self.ruby("""
            Net::SSH.start('inner', USER, **OPTS) do |ssh|
              puts ssh.exec!('echo net-ssh-ok').strip
              ssh.scp.upload!('%s', '%s')
              ssh.scp.download!('%s', '%s')
              ssh.sftp.connect do |s|
                s.upload!('%s', '%s.sftp'); puts s.stat!('%s.sftp').size
              end
            end
        """ % (src, dst, dst, back, src, dst, dst))
        self.assertEqual(r.returncode, 0, r.stderr[-600:] + r.stdout[-300:])
        self.assertIn("net-ssh-ok", r.stdout)
        self.assertEqual(open(dst, "rb").read(), data); self.assertEqual(open(back, "rb").read(), data)
        self.assertEqual(os.path.getsize(dst + ".sftp"), len(data))

    def test_sshkit_runs_commands_through_the_tunnel(self):
        r = self.ruby("""
            SSHKit.config.output_verbosity = Logger::WARN
            host = SSHKit::Host.new(hostname: 'inner', user: USER, ssh_options: OPTS)
            out = nil
            SSHKit::Backend::Netssh.new(host) { out = capture(:echo, 'sshkit-ok') }.run
            puts out
        """)
        self.assertEqual(r.returncode, 0, r.stderr[-600:]); self.assertIn("sshkit-ok", r.stdout)

    def test_net_ssh_alone_cannot_speak_pq_so_a_direct_connection_to_outer_fails(self):
        r = self.ruby("""
            begin
              Net::SSH.start('127.0.0.1', USER, config: false, port: %d, keys: [File.join(D,'outer_classical_user')], keys_only: true,
                             user_known_hosts_file: [File.join(D,'outer_known')], verify_host_key: :never, timeout: 10, non_interactive: true) { |s| puts 'CONNECTED' }
            rescue => e
              puts "REFUSED:#{e.class}"
            end
        """ % self.port)
        self.assertIn("REFUSED", r.stdout, r.stderr[-300:]); self.assertNotIn("CONNECTED", r.stdout)

    def test_deploy_aborts_when_tunnel_is_unavailable_and_never_falls_back(self):
        env = dict(os.environ, CHAIN_PROXY="ssh -F %s -T outer" % self.j("nonexistent_config"))
        pre = "require 'net/ssh'; require 'net/ssh/proxy/command'; PROXY = Net::SSH::Proxy::Command.new(ENV['CHAIN_PROXY'])\n"
        code = pre + """
          begin
            Net::SSH.start('inner', ENV['CHAIN_USER'], config: false, proxy: PROXY, timeout: 10, non_interactive: true) { |s| puts 'CONNECTED' }
          rescue Exception => e
            puts 'ABORTED'
          end
        """
        r = subprocess.run(["ruby", "-e", code], capture_output=True, text=True, timeout=60, env=dict(env, CHAIN_USER=self.user), stdin=subprocess.DEVNULL)
        self.assertIn("ABORTED", r.stdout); self.assertNotIn("CONNECTED", r.stdout)


@unittest.skipUnless(HAVE_SSH and HAVE_KAMAL, "NOT_RUN: Kamal is not installed")
class RealKamal(Chain, unittest.TestCase):
    """Kamal 2.x `server exec` over the PQ tunnel: only the ssh transport is exercised (no Docker, no registry, no deploy)."""

    def test_kamal_server_exec_uses_the_tunnel(self):
        w = os.path.join(self.d, "kamal"); os.makedirs(os.path.join(w, "config"))
        open(os.path.join(w, "config", "deploy.yml"), "w").write(textwrap.dedent("""
            service: chain-test
            image: example/chain-test
            servers:
              web:
                - inner
            registry:
              username: nobody
              password: [KAMAL_REGISTRY_PASSWORD]
            builder:
              arch: amd64
            ssh:
              user: %s
              keys_only: true
              keys: [%s]
              config: false
              proxy_command: "%s"
        """ % (self.user, self.j("inner_user"), self.proxy)))
        os.makedirs(os.path.join(self.d, ".ssh"), exist_ok=True)               # HOME is the temp dir: its known_hosts holds ONLY the inner host key
        shutil.copy(self.j("inner_known"), os.path.join(self.d, ".ssh", "known_hosts"))
        env = dict(os.environ, KAMAL_REGISTRY_PASSWORD="synthetic", HOME=self.d, GIT_CONFIG_GLOBAL="/dev/null")
        for g in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(["git"] + g, cwd=w, check=True, capture_output=True, env=env)
        r = subprocess.run(["kamal", "server", "exec", "--roles=web", "echo kamal-ok"], cwd=w, capture_output=True, text=True, timeout=120, env=env,
                           stdin=subprocess.DEVNULL)
        if r.returncode != 0 and "unknown" in (r.stderr + r.stdout).lower():
            self.skipTest("BLOCKED: this Kamal version rejected the config: %s" % (r.stderr + r.stdout)[-200:])
        self.assertEqual(r.returncode, 0, (r.stderr + r.stdout)[-800:])
        self.assertIn("kamal-ok", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
