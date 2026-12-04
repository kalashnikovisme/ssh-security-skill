#!/usr/bin/env python3
"""DigitalOcean Droplet Console compatibility (stdlib only, no network, no shell, never reads metadata or keys).

The Droplet Console (browser SSH client) and the Recovery Console (out-of-band VNC) are DIFFERENT things. This module
  detect        read-only: is this a DigitalOcean droplet with droplet-agent, which sshd port/config does the agent target
  render        write (to a directory you choose, not to the system) a dedicated console sshd config, a droplet-agent systemd
                drop-in that keeps the packaged ExecStart arguments, a closed-by-default nftables baseline and a systemd unit
  lint          check a console sshd config (isolation + the existing operations.py violation analysis)
  status|report classify the console state from facts (never PASS for infrastructure; control plane stays UNVERIFIED)
  jit ...       on-demand network access with nftables sets that have a kernel timeout (no daemon):
                open | close | status | check-closed | end-sessions
Applying anything to a system is done by the user (or through workflow_gate.py + exceptions.py): this script is typed so that
operations.analyze() can see its effects ("open" is an open_firewall violation that needs a per-violation exception).
"""
import argparse
import datetime
import fcntl
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TABLE = "do_console"
DEFAULT_TTL, MAX_TTL, MAX_WINDOW = 300, 900, 1800
UNIT_NAME = "droplet-agent.service"
PORT_FLAGS = ("-sshd_port", "-sshd_config")
SAFE_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# What the console sshd may negotiate. Classical entries exist ONLY because DigitalOcean documents no PQ support in the browser client
# (unverified: needs a real droplet). Each is a violation that needs its own exception (operations.config_effects reports them).
PQ_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
# user_sig default = the type the OWNER reported for the provider-managed temporary key (integrations/connectors.md); CONFIRM on a real droplet, then narrow
MIN_CLASSICAL = {"kex": ["curve25519-sha256"], "host_sig": ["ssh-ed25519"], "user_sig": ["ecdsa-sha2-nistp256"]}
CIPHERS = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
MACS = "hmac-sha2-512-etm@openssh.com"
FORBIDDEN_NAMES = re.compile(r"sha1|ssh-dss|cbc|diffie-hellman-group1|group14-sha1|group-exchange-sha1|arcfour|3des|blowfish|md5|hmac-sha1|ssh-rsa$", re.I)


# ------------------------------------------------------------------ detection (read-only)
def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def parse_execstart(text):
    """Last effective ExecStart= line of a unit (+drop-ins concatenated by the caller). Returns argv list or None."""
    last = None
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("ExecStart="):
            last = s[len("ExecStart="):].lstrip("@-:+!")      # '' (reset) is represented by an empty string
    return last.split() if last else None


def agent_flags(argv):
    out = {}
    for i, a in enumerate(argv or []):
        if a in PORT_FLAGS and i + 1 < len(argv):
            out[a] = argv[i + 1]
    return out


def detect(root="/"):
    """Facts only; never reads metadata, keys or key files. All paths relative to `root` (tests use a fixture tree)."""
    p = lambda x: os.path.join(root, x.lstrip("/"))
    vendor = (_read(p("/sys/class/dmi/id/sys_vendor")) or "").strip()
    unit = _read(p("/etc/systemd/system/droplet-agent.service")) or _read(p("/lib/systemd/system/droplet-agent.service"))
    dropins = ""
    ddir = p("/etc/systemd/system/droplet-agent.service.d")
    if os.path.isdir(ddir):
        for fn in sorted(os.listdir(ddir)):
            if fn.endswith(".conf"):
                dropins += (_read(os.path.join(ddir, fn)) or "") + "\n"
    binary = any(os.path.exists(p(b)) for b in ("/opt/digitalocean/bin/droplet-agent", "/usr/bin/droplet-agent"))
    argv = parse_execstart((unit or "") + "\n" + dropins)
    flags = agent_flags(argv)
    is_do = vendor.lower() == "digitalocean"
    return {"digitalocean_vendor": is_do, "droplet_agent_present": bool(binary or unit), "execstart_known": argv is not None,
            "agent_sshd_port": flags.get("-sshd_port"), "agent_sshd_config": flags.get("-sshd_config"),
            "agent_targets": "explicit-flags" if flags else ("sshd_config-first-Port (default)" if argv else "unknown"),
            "droplet_console": "available" if (is_do or binary) and argv is not None else ("unknown" if (is_do or binary) else "not-detected"),
            "recovery_console": "out-of-band: cannot be detected from inside the droplet; the USER must test it",
            "note": "Web Console working does not prove Recovery Console works. Detection never contacts the metadata service."}


# ------------------------------------------------------------------ rendering
def render_sshd(port, user, host_key, pid_file, kex=None, host_sig=None, user_sig=None, listen=("0.0.0.0", "::"), authorized=None):
    """A dedicated console sshd_config. Defaults: PQ KEX first, then the MINIMAL classical set (one KEX, one host key, one user-key
    algorithm). Pass kex/host_sig/user_sig to narrow further. Forbidden (SHA-1, DSA, CBC, DH groups) names are refused outright."""
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("invalid port")
    authorized = authorized or "%h/.ssh/" + "authorized" + "_keys"     # OpenSSH default PATH written into the config; this script never opens it
    if not SAFE_USER.match(user or "") or user == "root":
        raise ValueError("console user must be a dedicated non-root account")
    kex = kex or PQ_KEX + MIN_CLASSICAL["kex"]
    host_sig = host_sig or MIN_CLASSICAL["host_sig"]
    user_sig = user_sig or MIN_CLASSICAL["user_sig"]
    for lst in (kex, host_sig, user_sig):
        for n in lst:
            if FORBIDDEN_NAMES.search(n) or "*" in n or n[:1] in "+-^" or not re.fullmatch(r"[\w@.-]+", n):
                raise ValueError("algorithm %r is not allowed in the console profile" % n)
    for s in (host_key, pid_file, authorized):
        if re.search(r"\s", s):
            raise ValueError("paths with whitespace are not supported")
    lines = ["# DigitalOcean Console sshd (dedicated instance). NOT the main SSH service. Generated by do_console.py; synthetic template.",
             "Port %d" % port] + ["ListenAddress %s" % a for a in listen] + [
        "HostKey %s" % host_key, "PidFile %s" % pid_file, "AuthorizedKeysFile %s" % authorized,
        "KexAlgorithms %s" % ",".join(kex), "HostKeyAlgorithms %s" % ",".join(host_sig), "PubkeyAcceptedAlgorithms %s" % ",".join(user_sig),
        "CASignatureAlgorithms ssh-mldsa44-ed25519", "Ciphers %s" % CIPHERS, "MACs %s" % MACS,
        "AllowUsers %s" % user, "PermitRootLogin no", "PubkeyAuthentication yes", "PasswordAuthentication no",
        "KbdInteractiveAuthentication no", "PermitEmptyPasswords no", "HostbasedAuthentication no",
        "AllowAgentForwarding no", "AllowTcpForwarding no", "AllowStreamLocalForwarding no", "X11Forwarding no", "PermitTunnel no",
        "GatewayPorts no", "DisableForwarding yes", "PermitUserEnvironment no", "PermitUserRC no", "PermitTTY yes",
        "MaxAuthTries 2", "MaxSessions 1", "MaxStartups 2:50:4", "LoginGraceTime 20", "ClientAliveInterval 30", "ClientAliveCountMax 4",
        "LogLevel VERBOSE", "UsePAM yes"]
    return "\n".join(lines) + "\n"


def render_dropin(execstart_argv, port, config_path):
    """systemd drop-in for droplet-agent that KEEPS every packaged argument and only sets -sshd_port/-sshd_config.
    The packaged unit and the agent's update timer are untouched (so package updates keep working). Rollback = remove the file."""
    if not execstart_argv:
        raise ValueError("the packaged ExecStart is unknown: refusing to guess it")
    for v in (str(port), config_path):
        if re.search(r"\s", v):
            raise ValueError("whitespace in argument")
    out, skip = [], False
    for a in execstart_argv:
        if skip:
            skip = False
            continue
        if a in PORT_FLAGS:
            skip = True
            continue
        out.append(a)
    out += ["-sshd_port", str(port), "-sshd_config", config_path]
    return "[Service]\nExecStart=\nExecStart=%s\n" % " ".join(out)


def render_unit(sshd_bin, config_path, max_session_seconds=3600):
    """Console sshd as an on-demand service: not enabled (so closed after reboot), RuntimeMaxSec ends the service and every
    session in it (the maximum duration of an ESTABLISHED session, separate from the window for NEW connections)."""
    return ("[Unit]\nDescription=DigitalOcean Console sshd (on demand)\nAfter=network.target\n\n[Service]\nType=simple\n"
            "ExecStartPre=%s -t -f %s\nExecStart=%s -D -e -f %s\nRuntimeMaxSec=%d\nRestart=no\n\n"
            "# deliberately no install section: it never starts at boot\n" % (sshd_bin, config_path, sshd_bin, config_path, int(max_session_seconds)))


def render_nft(port, also_block=(), table=TABLE):
    """Closed baseline. Own table: no other table, UFW, Docker or Kamal rule is touched. Existing connections survive closing
    (ct state established) until end-sessions. Sets are empty at load => after reboot nothing is open."""
    ports = [port] + [int(x) for x in also_block if int(x) != port]
    drops = "\n".join("    tcp dport %d drop" % p for p in ports[1:])
    return ("table inet %s {\n  set allow4 { type ipv4_addr; flags interval,timeout; }\n  set allow6 { type ipv6_addr; flags interval,timeout; }\n"
            "  chain input {\n    type filter hook input priority -10; policy accept;\n"
            "    tcp dport %d ct state established,related accept\n    tcp dport %d ip saddr @allow4 accept\n"
            "    tcp dport %d ip6 saddr @allow6 accept\n    tcp dport %d drop\n%s%s  }\n}\n"
            % (table, port, port, port, port, drops, "\n" if drops else ""))


def render_boot_unit(nft_bin, nft_file):
    return ("[Unit]\nDescription=DigitalOcean Console firewall baseline (closed)\nBefore=network-pre.target\nWants=network-pre.target\n\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s -f %s\n\n[Install]\nWantedBy=multi-user.target\n" % (nft_bin, nft_file))


# ------------------------------------------------------------------ lint
def lint_config(text, base_dir="/etc/ssh"):
    """Isolation findings (strings) + the typed violations operations.py would require exceptions for."""
    import operations
    cfg = operations.parse_sshd(text, base_dir, read=lambda p: "")
    f = []
    want = {"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "allowtcpforwarding": "no",
            "allowagentforwarding": "no", "allowstreamlocalforwarding": "no", "x11forwarding": "no", "permittunnel": "no", "gatewayports": "no",
            "permitemptypasswords": "no", "hostbasedauthentication": "no", "permituserenvironment": "no"}
    for k, v in want.items():
        got = (cfg.get(("", k)) or ["<missing>"])[0].lower()
        if got != v:
            f.append("%s is %s, must be %s" % (k, got, v))
    au = cfg.get(("", "allowusers")) or []
    if len(au) != 1 or len(au[0].split()) != 1 or "*" in au[0] or "?" in au[0] or au[0].split()[0] == "root":
        f.append("AllowUsers must name exactly one dedicated non-root user")
    if not cfg.get(("", "maxsessions")) or int(cfg[("", "maxsessions")][0]) > 2:
        f.append("MaxSessions must be <= 2")
    if not cfg.get(("", "maxstartups")):
        f.append("MaxStartups missing")
    for kw in ("kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "ciphers", "macs"):
        v = (cfg.get(("", kw)) or [""])[0]
        if not v or v[0] in "+-^":
            f.append("%s must be an explicit list (a +/-/^ modifier or absent keyword keeps the OpenSSH defaults)" % kw)
        elif FORBIDDEN_NAMES.search(v) or "*" in v:
            f.append("%s contains a forbidden or wildcard algorithm" % kw)
    if not cfg.get(("", "pidfile")):
        f.append("PidFile missing (needed by end-sessions)")
    if "any" in [x.lower() for x in cfg.get(("", "authorizedkeysfile")) or []] or not cfg.get(("", "authorizedkeysfile")):
        f.append("AuthorizedKeysFile must be explicit (the droplet-agent reads the first value to place its temporary keys)")
    viol = operations.config_effects(None, text, base_dir, read=lambda p: "")
    return f, viol


def main_excludes_console_user(main_text, user, base_dir="/etc/ssh"):
    """Would the MAIN sshd accept the console user's temporary keys? True only if AllowUsers/AllowGroups exists and cannot match `user`
    (conservative: any group list or pattern that may match = not proven). Returns (bool, reason)."""
    import fnmatch
    import operations
    cfg = operations.parse_sshd(main_text, base_dir, read=lambda p: "")
    deny = [d for v in cfg.get(("", "denyusers")) or [] for d in v.split()]
    if any(fnmatch.fnmatchcase(user, d) for d in deny):
        return True, "main sshd DenyUsers matches the console user"
    allow = [d for v in cfg.get(("", "allowusers")) or [] for d in v.split()]
    if cfg.get(("", "allowgroups")):
        return False, "AllowGroups is used: group membership of the console user is not proven"
    if not allow:
        return False, "main sshd has no AllowUsers: the console user's temporary keys would also work on the main SSH"
    if any(fnmatch.fnmatchcase(user, a.split("@")[0]) for a in allow):
        return False, "main sshd AllowUsers matches the console user"
    return True, "main sshd AllowUsers does not match the console user"


# ------------------------------------------------------------------ status model
S_PQ, S_CLOSED, S_TEMP, S_SESSION, S_PUBLIC, S_UNKNOWN = ("CONSOLE_FULLY_POST_QUANTUM", "LEGACY_CLOSED_ON_DEMAND", "LEGACY_TEMPORARILY_OPEN_BY_EXCEPTION",
                                                           "LEGACY_SESSION_ACTIVE", "LEGACY_PERMANENTLY_PUBLIC", "UNKNOWN")


def _b(x):
    return x if isinstance(x, bool) else None


def classify(f, today=None):
    """f: dict of facts. Unknown/missing => UNKNOWN. Never an infrastructure PASS for a legacy console."""
    today = today or datetime.date.today()
    f = f if isinstance(f, dict) else {}
    exp = f.get("exception_expires")
    try:
        exc_valid = f.get("exception_valid") is True and exp is not None and datetime.date.fromisoformat(exp) >= today
    except (TypeError, ValueError):
        exc_valid = False
    # a provider blog post or a bare claim is not evidence: only a negotiated, filtered connection record of the CONSOLE path counts
    pq = _b(f.get("console_fully_pq")) if f.get("console_pq_evidence") == "negotiated_connection" else None
    jit = f.get("jit_state")
    if pq is True and f.get("legacy_console_sshd_reachable") is False:
        state = S_PQ
    elif f.get("console_sshd_permanently_public") is True or jit == "permanently_open":
        state = S_PUBLIC
    elif f.get("active_legacy_sessions") is True:
        state = S_SESSION
    elif jit == "open":
        state = S_TEMP if exc_valid else S_UNKNOWN
    elif jit == "closed" and pq is not True:
        state = S_CLOSED
    else:
        state = S_UNKNOWN
    web_ok = f.get("web_console_user_verified") is True
    rec_ok = f.get("recovery_console_user_verified_with_os_login") is True
    notes = []
    if state in (S_CLOSED, S_TEMP, S_SESSION, S_PUBLIC):
        notes.append("legacy path exists: infrastructure is NOT PASS; JIT, firewall, temporary keys and a separate user do not replace post-quantum cryptography")
    if state == S_TEMP and not exc_valid:
        notes.append("exception missing or expired")
    if state == S_PQ and not web_ok:
        notes.append("Web Console not verified by the user: compatibility not proven")
    may_activate = bool(exc_valid) and state in (S_CLOSED, S_TEMP, S_SESSION)
    return {"console_state": state, "infrastructure_pass": False if state != S_PQ else (state == S_PQ and web_ok and rec_ok and f.get("control_plane_verified") is True),
            "main_pq_ssh": f.get("main_pq_ssh", "UNKNOWN"), "droplet_console_ssh": state, "recovery_console": "VERIFIED_BY_USER" if rec_ok else "NOT_VERIFIED",
            "web_console_check": "VERIFIED_BY_USER" if web_ok else "NOT_VERIFIED", "cloud_firewall": f.get("cloud_firewall", "UNKNOWN"),
            "host_firewall": f.get("host_firewall", "UNKNOWN"), "exceptions": "valid until %s" % exp if exc_valid else "none valid",
            "jit": jit or "UNKNOWN", "jit_remaining_seconds": f.get("jit_remaining_seconds"), "active_legacy_sessions": f.get("active_legacy_sessions", "UNKNOWN"),
            "control_plane_crypto": "UNVERIFIED (DigitalOcean's PQC post covers its domains, not SSH, Droplet Console or its control plane)",
            "may_activate_legacy": may_activate,
            "legacy_removal_or_firewall_change_allowed": bool(rec_ok and web_ok),     # needs the user-tested Recovery Console AND a verified Web Console
            "notes": notes + ([] if rec_ok else ["Recovery Console (with OS login) not verified by the user: do not disable legacy SSH or change the firewall"])}


def path_record(f, name="do-console"):
    """access_paths entry for policy_engine.eval_paths (kind jit: only an approved exception can make it anything but FAIL)."""
    return {"name": name, "classical": True, "jit": True, "public": f.get("jit_state") in ("open", "permanently_open") or f.get("console_sshd_permanently_public") is True,
            "reachable_outside_tunnel": f.get("console_sshd_permanently_public") is True, "ipv6_open": f.get("ipv6_open") is True,
            "ipv6_firewalled": f.get("ipv6_firewalled") is True, "via_tunnel": False, "algorithm": f.get("console_algorithm"), "connection": None}


def legacy_port_findings(listeners, console_port, main_port):
    """Public SSH listeners other than the main PQ port and the console port (e.g. a forgotten port 22)."""
    return ["port %s: public SSH listener is neither the main PQ SSH nor the console service" % l.get("port")
            for l in listeners or [] if l.get("is_ssh") and l.get("exposure") == "public" and l.get("port") not in (console_port, main_port)]


# ------------------------------------------------------------------ JIT (nftables sets with kernel timeouts)
class Jit:
    def __init__(self, port, nft="nft", table=TABLE, state_dir="/run/do-console", pid_file=None, expires=None, max_ttl=MAX_TTL, max_window=MAX_WINDOW, run=None):
        self.port, self.nft, self.table, self.state_dir = int(port), nft, table, state_dir
        self.pid_file, self.expires, self.max_ttl, self.max_window = pid_file, expires, max_ttl, max_window
        self.run = run or (lambda argv, **kw: subprocess.run(argv, capture_output=True, text=True, timeout=20, **kw))

    # --- nft helpers (argv lists only)
    def _nft(self, *args, stdin=None):
        return self.run([self.nft] + list(args), input=stdin) if stdin else self.run([self.nft] + list(args))

    def elements(self):
        """{'allow4': [(cidr, remaining_s)], 'allow6': [...]} ; raises RuntimeError if the table cannot be read."""
        out = {}
        for s in ("allow4", "allow6"):
            r = self._nft("-j", "list", "set", "inet", self.table, s)
            if r.returncode != 0:
                raise RuntimeError("cannot read set %s: %s" % (s, r.stderr.strip()[:120]))
            items = []
            for blk in json.loads(r.stdout).get("nftables", []):
                for e in (blk.get("set") or {}).get("elem", []) or []:
                    e = e.get("elem", e)
                    v = e.get("val")
                    if isinstance(v, dict) and "prefix" in v:
                        v = "%s/%s" % (v["prefix"]["addr"], v["prefix"]["len"])
                    items.append((str(v), e.get("expires", 0) if isinstance(e, dict) else 0))
            out[s] = items
        return out

    def _lock(self):
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(self.state_dir, "lock"), os.O_CREAT | os.O_RDWR, 0o600)
        end = time.time() + 10
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError:
                if time.time() > end:
                    os.close(fd)
                    raise RuntimeError("another activation is in progress")
                time.sleep(0.05)

    def _state_path(self):
        return os.path.join(self.state_dir, "window.json")

    def _sources(self, froms):
        nets = []
        for s in froms:
            if s == "UNCONFIRMED-PROXY-RANGE-ANY":
                nets += [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
                continue
            n = ipaddress.ip_network(s, strict=True)
            if n.prefixlen < (16 if n.version == 4 else 32):
                raise ValueError("source %s is broader than /16 (IPv4) or /32 (IPv6): not accepted. Do not trust whole provider ranges" % s)
            nets.append(n)
        if not nets:
            raise ValueError("--from is required: DigitalOcean publishes no console-only proxy range (unconfirmed); give your confirmed CIDR, "
                             "or the literal UNCONFIRMED-PROXY-RANGE-ANY to accept an any-source window")
        return nets

    def check_closed(self):
        el = self.elements()
        return not el["allow4"] and not el["allow6"], el

    def open(self, froms, ttl=DEFAULT_TTL, today=None):
        today = today or datetime.date.today()
        if self.expires is None:
            raise RuntimeError("no exception expiry configured: refusing (the registered exception decides, not this script)")
        if datetime.date.fromisoformat(self.expires) < today:
            raise RuntimeError("the exception has expired: new activation is forbidden")
        ttl = int(ttl)
        if not 1 <= ttl <= self.max_ttl:
            raise ValueError("ttl must be 1..%d seconds" % self.max_ttl)
        nets = self._sources(froms)
        fd = self._lock()
        try:
            now = time.time()
            st = None
            try:
                with open(self._state_path()) as fh:
                    st = json.load(fh)
            except (OSError, ValueError):
                pass
            closed, _ = self.check_closed()
            if not closed and not st:
                raise RuntimeError("access is open but its start is unknown: close it first")
            if st and not closed and now - st["first_open"] + ttl > self.max_window:
                raise RuntimeError("maximum total window (%ds) reached: close and re-activate deliberately" % self.max_window)
            first = st["first_open"] if st and not closed else now
            by_set = {"allow4": [n for n in nets if n.version == 4], "allow6": [n for n in nets if n.version == 6]}
            for sname, ns in by_set.items():
                if not ns:
                    continue
                self._nft("flush", "set", "inet", self.table, sname)
                items = ", ".join("%s timeout %ds" % (n, ttl) for n in ns)
                r = self._nft("add", "element", "inet", self.table, sname, "{ %s }" % items)
                if r.returncode != 0:
                    self._emergency_close()
                    raise RuntimeError("firewall change failed, access forced closed: %s" % r.stderr.strip()[:120])
            with open(self._state_path(), "w") as fh:
                json.dump({"first_open": first}, fh)
            _, el = self.check_closed()
            if not any(el.values()):
                self._emergency_close()
                raise RuntimeError("could not verify the window; access forced closed")
            return el
        finally:
            os.close(fd)

    def _emergency_close(self):
        for s in ("allow4", "allow6"):
            self._nft("flush", "set", "inet", self.table, s)

    def close(self, end_sessions=False):
        fd = self._lock()
        try:
            self._emergency_close()
            try:
                os.unlink(self._state_path())
            except OSError:
                pass
            closed, _ = self.check_closed()
            if not closed:
                raise RuntimeError("could not verify closure")
        finally:
            os.close(fd)
        return self.end_sessions() if end_sessions else 0

    def end_sessions(self):
        """SIGTERM the per-connection children of the console sshd master (pid from PidFile). Existing sessions are NOT ended by close."""
        if not self.pid_file:
            raise RuntimeError("--pid-file is required")
        with open(self.pid_file) as fh:
            master = int(fh.read().strip())
        n = 0
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            try:
                with open("/proc/%s/stat" % d) as fh:
                    st = fh.read()
                ppid = int(st.rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                continue
            if ppid == master:
                try:
                    os.kill(int(d), signal.SIGTERM)
                    n += 1
                except OSError:
                    pass
        return n


# ------------------------------------------------------------------ CLI
def _jit_from_args(a):
    return Jit(a.port, nft=a.nft_bin, table=a.table, state_dir=a.state_dir, pid_file=a.pid_file, expires=a.exception_expires,
               max_ttl=a.max_ttl, max_window=a.max_window)


def main(argv):
    ap = argparse.ArgumentParser(prog="do_console.py", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("detect"); d.add_argument("--root", default="/")
    r = sub.add_parser("render", help="write artifacts into --out (never into the system)")
    r.add_argument("--out", required=True); r.add_argument("--port", type=int, required=True); r.add_argument("--user", required=True)
    r.add_argument("--host-key", default="/etc/ssh/do-console/ssh_host_ed25519_key"); r.add_argument("--pid-file", default="/run/sshd-do-console.pid")
    r.add_argument("--config-path", default="/etc/ssh/sshd_do_console_config"); r.add_argument("--sshd-bin", default="/usr/sbin/sshd")
    r.add_argument("--nft-bin", default="/usr/sbin/nft"); r.add_argument("--max-session-seconds", type=int, default=3600)
    r.add_argument("--also-block", type=int, action="append", default=[], help="extra legacy public port to drop (only after user consent)")
    r.add_argument("--unit-root", default="/"); r.add_argument("--no-ipv6", action="store_true")
    for fl in ("kex", "host-sig", "user-sig"):
        r.add_argument("--" + fl, help="comma list narrowing the console profile (each classical name still needs its own exception)")
    l = sub.add_parser("lint"); l.add_argument("config"); l.add_argument("--main-config"); l.add_argument("--user")
    s = sub.add_parser("report"); s.add_argument("facts", help="JSON file of facts")
    j = sub.add_parser("jit")
    j.add_argument("action", choices=["open", "close", "status", "check-closed", "end-sessions"])
    j.add_argument("--port", type=int, required=True); j.add_argument("--from", dest="froms", action="append", default=[])
    j.add_argument("--ttl", type=int, default=DEFAULT_TTL); j.add_argument("--nft-bin", default="nft"); j.add_argument("--table", default=TABLE)
    j.add_argument("--state-dir", default="/run/do-console"); j.add_argument("--pid-file"); j.add_argument("--exception-expires")
    j.add_argument("--max-ttl", type=int, default=MAX_TTL); j.add_argument("--max-window", type=int, default=MAX_WINDOW)
    j.add_argument("--end-sessions", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "detect":
            print(json.dumps(detect(a.root), indent=2)); return 0
        if a.cmd == "render":
            os.makedirs(a.out, exist_ok=True)
            det = detect(a.unit_root)
            argv0 = None
            unit = _read(os.path.join(a.unit_root, "etc/systemd/system/droplet-agent.service")) or _read(os.path.join(a.unit_root, "lib/systemd/system/droplet-agent.service"))
            argv0 = parse_execstart(unit)
            files = {"sshd_do_console_config": render_sshd(a.port, a.user, a.host_key, a.pid_file, listen=("0.0.0.0",) if a.no_ipv6 else ("0.0.0.0", "::"),
                                            kex=a.kex.split(",") if a.kex else None, host_sig=a.host_sig.split(",") if a.host_sig else None,
                                            user_sig=a.user_sig.split(",") if a.user_sig else None),
                     "do-console-sshd.service": render_unit(a.sshd_bin, a.config_path, a.max_session_seconds),
                     "do_console.nft": render_nft(a.port, a.also_block), "do-console-baseline.service": render_boot_unit(a.nft_bin, "/etc/do_console.nft")}
            if argv0:
                files["droplet-agent-10-console-sshd.conf"] = render_dropin(argv0, a.port, a.config_path)
            else:
                print("droplet-agent ExecStart not found under %s: drop-in NOT rendered (will not guess the packaged arguments)" % a.unit_root)
            for n, t in files.items():
                with open(os.path.join(a.out, n), "w") as f:
                    f.write(t)
                print("wrote", os.path.join(a.out, n))
            return 0
        if a.cmd == "lint":
            f, v = lint_config(_read(a.config) or "")
            if a.main_config and a.user:
                ok, why = main_excludes_console_user(_read(a.main_config) or "", a.user)
                if not ok:
                    f.append(why)
            for x in f:
                print("FINDING:", x)
            for x in v:
                print("EXCEPTION NEEDED:", json.dumps(x, sort_keys=True))
            return 1 if f else 0
        if a.cmd == "report":
            print(json.dumps(classify(json.load(open(a.facts))), indent=2)); return 0
        jit = _jit_from_args(a)
        if a.action == "open":
            print(json.dumps(jit.open(a.froms, a.ttl), indent=1)); return 0
        if a.action == "close":
            n = jit.close(a.end_sessions)
            print("closed for NEW connections; %s" % ("%d established session(s) terminated" % n if a.end_sessions else "ESTABLISHED sessions were NOT ended (use end-sessions)")); return 0
        if a.action == "end-sessions":
            print("terminated %d connection(s)" % jit.end_sessions()); return 0
        closed, el = jit.check_closed()
        print("CLOSED" if closed else "OPEN %s" % json.dumps(el))
        return 0 if (closed or a.action == "status") else 3
    except (RuntimeError, ValueError, OSError) as ex:
        print("refused: %s" % ex, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
