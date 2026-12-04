#!/usr/bin/env python3
"""Evidence collector, tamper-evident store and consent ledger (stdlib only, no network beyond the user's own ssh).

WHY: the policy engine must not grade JSON an LLM wrote. Facts enter the store only through collectors in this file
(they run the user's own ssh/sshd read-only tools and keep ONLY allowlisted facts); user statements enter only through
scripts/consent.py (interactive TTY). The engine's PASS requires evidence assembled from here.

Two separate categories, never mixed:
  AUTOMATIC     records written by collectors:  id, check, source, executed_at, scope(server, transport), tool_version,
                result, status(OK|UNKNOWN|FAILED), expires_at, limitations, config_hash
  USER          attestations/consents written by consent.py:  a human typed a one-time code on /dev/tty. They are reported
                as "user-confirmed" and are NEVER presented as technically verified.

Integrity: each ledger is a hash chain with an HMAC per entry (key in the store directory, mode 0600). Detects accidental or
sloppy edits and agent-forged JSON. TRUST BOUNDARY (honest): a process running as the SAME OS user can read the key and forge
entries. Real separation needs the store to be owned by another account (see docs/ENFORCEMENT.md). Treat this as strong
defence against mistakes and against an agent that simply writes JSON, not as protection against a hostile same-user process.

  evidence.py collect-connection --store DIR --server ALIAS --dest D [--name primary|deployment|backup|tunnel] [--ssh-config F]
  evidence.py collect-client     --store DIR --server ALIAS --dest D [--ssh-config F]
  evidence.py collect-sshd       --store DIR --server ALIAS [--match-spec user=u,host=h,addr=192.0.2.1] [--sshd-config F]
  evidence.py collect-listeners  --store DIR --server ALIAS
  evidence.py collect-software   --store DIR --server ALIAS
  evidence.py collect-measures   --store DIR --server ALIAS        (compensating measures derived from sshd -T / ss)
  evidence.py collect-cert-ca    --store DIR --server ALIAS --role host|user --cert FILE
  evidence.py collect-files      --store DIR --server ALIAS --label NAME --path FILE [--path FILE ...]   (CI/CD and deploy configs: change detection)
  evidence.py plan-set           --store DIR --server ALIAS --hash PLANHASH   (new plan epoch; voids older approvals even if the hash is reused)
  evidence.py show               --store DIR --server ALIAS        (summary only, no raw data)
  evidence.py verify             --store DIR
"""
import argparse
import datetime
import fcntl
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inventory  # noqa: E402
import negotiated  # noqa: E402
import policy_engine as pe  # noqa: E402

VERSION_FILE = os.path.join(HERE, "..", "VERSION")


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"))


def digest(o):
    return hashlib.sha256(canon(o).encode()).hexdigest()


ANCHOR_SKEW = 120   # seconds of clock skew tolerated for "future" timestamps


def anchor_dir():
    return os.environ.get("SSH_SECURITY_ANCHOR_DIR") or os.path.join(os.path.expanduser("~"), ".local", "state", "ssh-security-skill", "anchors")


class Ledger:
    """Append-only hash chain with per-entry HMAC, exclusive lock, torn-write recovery and an external ANCHOR.

    The anchor (sequence number + head MAC) is stored OUTSIDE the store directory. A restored older copy of the store is
    shorter than the anchor / has a different MAC at the anchor position and is reported. A same-user attacker can rewind
    the anchor too: only an anchor kept by another OS account (isolated enforcement) closes that."""

    def __init__(self, store, name):
        self.store, self.path = store, os.path.join(store, name + ".jsonl")
        self.keyfile = os.path.join(store, ".key")
        self.anchor = os.path.join(anchor_dir(), hashlib.sha256(os.path.realpath(self.path).encode()).hexdigest()[:24] + ".json")

    def _key(self, create):
        if not os.path.exists(self.keyfile):
            if not create:
                return None
            os.makedirs(self.store, mode=0o700, exist_ok=True)
            fd = os.open(self.keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
        with open(self.keyfile) as f:
            return bytes.fromhex(f.read().strip())

    def _anchor_read(self):
        try:
            with open(self.anchor) as f:
                a = json.load(f)
            return int(a["count"]), str(a["head"])
        except (OSError, ValueError, KeyError, TypeError):
            return "bad" if os.path.exists(self.anchor) else None

    def _anchor_write(self, count, head):
        try:
            os.makedirs(os.path.dirname(self.anchor), mode=0o700, exist_ok=True)
            tmp = self.anchor + ".tmp%d" % os.getpid()
            with open(tmp, "w") as f:
                json.dump({"count": count, "head": head}, f)
                f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.anchor)
        except OSError as ex:
            raise RuntimeError("cannot write the ledger anchor (%s): entry not trusted" % ex.__class__.__name__)

    def read(self):
        """Return (entries, error). error is None only if the whole chain verifies AND matches the external anchor.
        An unterminated final line is a torn write (crash): it is ignored, never trusted (see recover())."""
        anc = self._anchor_read()
        if anc == "bad":
            return [], "ledger anchor is unreadable or garbled: refusing to trust the ledger"
        if not os.path.exists(self.path):
            return ([], "ledger is missing but an anchor says it had %d entries (deleted or rolled back)" % anc[0]) if anc and anc[0] else ([], None)
        key = self._key(False)
        if key is None:
            return [], "ledger exists but key is missing"
        out, prev = [], "0" * 64
        with open(self.path) as f:
            data = f.read()
        lines = data.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        elif lines:
            lines.pop()            # unterminated tail = torn write, ignored
        for n, line in enumerate(lines):
            try:
                e = json.loads(line)
                good = hmac.new(key, (prev + canon(e["body"]) + str(e["seq"])).encode(), "sha256").hexdigest()
                if e["seq"] != n or e["prev"] != prev or not hmac.compare_digest(e["mac"], good):
                    return [], "ledger entry %d fails verification" % n
            except (ValueError, KeyError, TypeError):
                return [], "ledger entry %d is malformed" % n
            prev = e["mac"]
            out.append(e)
        if anc and anc[0]:
            if len(out) < anc[0]:
                return [], "ledger has %d entries but the anchor recorded %d: restored from an older copy or truncated" % (len(out), anc[0])
            if out[anc[0] - 1]["mac"] != anc[1]:
                return [], "ledger history differs from the anchor at entry %d: replaced" % (anc[0] - 1)
        return out, None

    def append(self, body):
        os.makedirs(self.store, mode=0o700, exist_ok=True)
        lockfd = os.open(self.path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lockfd, fcntl.LOCK_EX)
            entries, err = self.read()
            if err:
                raise RuntimeError("refusing to append to a broken ledger: " + err)
            key = self._key(True)
            prev = entries[-1]["mac"] if entries else "0" * 64
            seq = len(entries)
            body = dict(body, id="%s-%d" % (os.path.basename(self.path)[0], seq))
            mac = hmac.new(key, (prev + canon(body) + str(seq)).encode(), "sha256").hexdigest()
            line = json.dumps({"seq": seq, "prev": prev, "body": body, "mac": mac}) + "\n"
            self._drop_torn_tail()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line)
                f.flush(); os.fsync(f.fileno())
            self._anchor_write(seq + 1, mac)
            return body
        finally:
            fcntl.flock(lockfd, fcntl.LOCK_UN)
            os.close(lockfd)

    def _drop_torn_tail(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb+") as f:
            data = f.read()
            if data and not data.endswith(b"\n"):
                f.truncate(data.rfind(b"\n") + 1)


def tool_version():
    try:
        return open(VERSION_FILE).read().strip()
    except OSError:
        return "unknown"


def machine_id():
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p) as f:
                v = f.read().strip()
            if v:
                return v
        except OSError:
            continue
    return None


def node_id(store):
    """Opaque identifier of THIS machine, derived with the store's secret key: the agent sees only a keyed digest, never the machine id."""
    mid = machine_id()
    key = Ledger(store, "evidence")._key(True)
    return hmac.new(key, ("node|" + mid).encode(), "sha256").hexdigest()[:16] if mid else None


def _hash_files(paths, depth=0):
    h, names = hashlib.sha256(), []
    for p in paths:
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            return None
        h.update(b"F" + p.encode() + b"\0" + data + b"\0")
        for m in re.finditer(rb"^\s*Include(?:\s+|\s*=\s*)(.+)$", data, re.M | re.I):
            if depth >= 5:
                return None
            for pat in m.group(1).decode(errors="replace").split():
                pat = pat if os.path.isabs(pat) else os.path.join(os.path.dirname(p), pat)
                sub = sorted(glob.glob(pat))
                names.append(pat + ":" + ",".join(sub))
                sh = _hash_files(sub, depth + 1) if sub else ""
                if sh is None:
                    return None
                h.update(sh.encode())
    h.update("|".join(names).encode())
    return h.hexdigest()


CMD_ALLOW = (("ss",), ("ssh", "-G"), ("ssh", "-V"))


def current_inputs_hash(inputs):
    """Recompute the fingerprint of what a record was derived from. None = cannot be recomputed (record counts as stale).
    inputs: {"files": [...], "binaries": [...], "cmds": [[argv], ...]}"""
    if not isinstance(inputs, dict):
        return None
    h = hashlib.sha256()
    if inputs.get("files"):
        fh = _hash_files(list(inputs["files"]))
        if fh is None:
            return None
        h.update(b"files" + fh.encode())
    for b in inputs.get("binaries") or []:
        bh = inventory.file_sha256(os.path.realpath(b))
        if bh is None:
            return None
        h.update(b"bin" + os.path.realpath(b).encode() + bh.encode())
    for argv in inputs.get("cmds") or []:
        if not any(list(argv[:len(a)]) == list(a) for a in CMD_ALLOW):
            return None
        try:
            p = subprocess.run(list(argv), capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if p.returncode != 0:
            return None
        out = p.stdout + (p.stderr if argv[:2] == ["ssh", "-V"] else "")
        if argv[0] == "ss":      # Recv-Q/Send-Q fluctuate: only the set of local addresses counts
            out = "\n".join(sorted(l.split()[3] for l in p.stdout.splitlines() if len(l.split()) > 3))
        h.update(b"cmd" + canon(argv).encode() + out.encode())
    return h.hexdigest()


def record(store, server, check, source, scope, result, status, ttl=3600, limitations=(), config_hash=None, transport=None, inputs=None):
    t = now()
    body = {"kind": "automatic", "check": check, "source": source, "executed_at": iso(t),
            "scope": dict(scope or {}, server=server, transport=transport, node=node_id(store), collected_by="local"),
            "tool_version": tool_version(), "result": result, "status": status, "expires_at": iso(t + datetime.timedelta(seconds=ttl)),
            "limitations": list(limitations), "config_hash": config_hash,
            "inputs": inputs, "inputs_hash": current_inputs_hash(inputs) if inputs else None}
    return Ledger(store, "evidence").append(body)


# ---------------------------------------------------------------- collectors (each keeps only allowlisted facts)
def _ssh_g_argv(dest, ssh_config, options=()):
    argv = ["ssh", "-G"]
    for o in options:
        argv += ["-o", o]
    return argv + (["-F", ssh_config] if ssh_config else []) + ["--", dest]


def collect_connection(store, server, dest, name="primary", ssh_config=None, options=()):
    if ssh_config and unsafe_ssh_config(ssh_config):
        return record(store, server, "connection.%s" % name, "negotiated.py", {}, {}, "FAILED", transport=name,
                      limitations=["ssh config contains Match exec/ProxyCommand/Include-style directives that would run commands or hide files: refused"])
    facts = negotiated.run(dest, ssh_config, 10, options)
    conn, lim = negotiated.to_evidence(facts)
    conn["name"] = name
    status = "OK" if conn.get("auth_final_success") and not facts.get("conflicts") and facts.get("client_config_checked") and not facts.get("via_proxy") else "UNKNOWN"
    cfg_hash = digest(facts.get("client_config") or {})
    g = None
    try:
        g = _ssh_g(dest, ssh_config)
    except (OSError, subprocess.TimeoutExpired):
        pass
    port = int(g["port"]) if g and (g.get("port") or "").isdigit() else None
    return record(store, server, "connection.%s" % name, "negotiated.py (ssh -vvv, stderr only)", {"dest_alias": dest, "dest_port": port}, conn, status,
                  limitations=lim, config_hash=cfg_hash, transport=name,
                  inputs={"cmds": [_ssh_g_argv(dest, ssh_config, options)], "files": [ssh_config] if ssh_config else []})


UNSAFE_SSH_CFG = re.compile(r"^\s*(match\b.*\bexec\b|proxycommand|localcommand|permitlocalcommand|knownhostscommand|remotecommand|include)\b", re.I | re.M)


def unsafe_ssh_config(path):
    """`ssh -G` EVALUATES `Match exec` and friends: refuse configs that can run commands or pull in unseen files."""
    try:
        with open(path) as f:
            return bool(UNSAFE_SSH_CFG.search(f.read()))
    except OSError:
        return True


def _ssh_g(dest, ssh_config):
    if ssh_config and unsafe_ssh_config(ssh_config):
        return None
    p = subprocess.run(_ssh_g_argv(dest, ssh_config), capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        return None
    d = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        d[k] = v.strip()
    return d


def collect_client(store, server, dest, ssh_config=None):
    d = _ssh_g(dest, ssh_config)
    if d is None:
        return record(store, server, "client.config", "ssh -G", {}, {}, "FAILED", limitations=["ssh -G failed"])
    lists = {k: d.get(k, "").split(",") for k in ("kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms")}
    res = {"client_offered": {"kex": lists["kexalgorithms"], "host_sig": lists["hostkeyalgorithms"], "user_sig": lists["pubkeyacceptedalgorithms"]},
           "strict_host_key_checking": d.get("stricthostkeychecking") in ("yes", "true"),
           "optional_pq_flag": False}
    lim = ["optional_pq_flag=False only means the PQ algorithm lists are pinned in the config; an env-var/flag wrapper outside ssh config is not visible"]
    ch = digest({k: d.get(k) for k in sorted(d) if k not in ("hostname", "user", "identityfile", "port")})
    return record(store, server, "client.config", "ssh -G (no network)", {"dest_alias": dest}, res, "OK", limitations=lim, config_hash=ch,
                  inputs={"cmds": [_ssh_g_argv(dest, ssh_config)], "files": [ssh_config] if ssh_config else []})


def sshd_binary():
    return shutil.which("sshd") or next((p for p in ("/usr/sbin/sshd", "/usr/bin/sshd") if os.path.exists(p)), None)


def instance_id(sshd_config):
    """Identifier of ONE sshd instance = its configuration file (a second sshd with another config is another instance)."""
    return "cfg:" + hashlib.sha256(os.path.realpath(sshd_config or "/etc/ssh/sshd_config").encode()).hexdigest()[:12]


def collect_sshd(store, server, match_spec=None, sshd_config=None):
    cfgpath = sshd_config or "/etc/ssh/sshd_config"
    inst = instance_id(cfgpath)
    binary = sshd_binary()
    inputs = {"files": [cfgpath], "binaries": [binary] if binary else []}
    sc = {"instance": inst}
    cmd = ["sshd", "-T"] + (["-f", sshd_config] if sshd_config else []) + (["-C", match_spec] if match_spec else [])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except OSError as ex:
        return record(store, server, "server.config", "sshd -T", sc, {}, "FAILED", limitations=["cannot run sshd -T: %s" % ex.__class__.__name__])
    if p.returncode != 0:
        return record(store, server, "server.config", "sshd -T", sc, {}, "FAILED", limitations=["sshd -T failed (needs read access to host keys / root)"])
    d = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        d.setdefault(k.lower(), []).append(v.strip())      # OpenSSH 10.x prints CamelCase keywords, older versions lower case
    first = lambda k: (d.get(k) or [""])[0]
    lst = lambda k: [x for x in first(k).split(",") if x]
    insecure = []
    for k, bad in (("passwordauthentication", "yes"), ("permitemptypasswords", "yes"), ("permitrootlogin", "yes"),
                   ("kbdinteractiveauthentication", "yes"), ("gatewayports", "yes"), ("allowtcpforwarding", "yes"),
                   ("x11forwarding", "yes"), ("hostbasedauthentication", "yes")):
        if first(k) == bad:
            insecure.append("%s=%s" % (k, bad))
    res = {"offered": {"kex": lst("kexalgorithms"), "host_sig": lst("hostkeyalgorithms"), "user_sig": lst("pubkeyacceptedalgorithms")},
           "ciphers": lst("ciphers"), "macs": lst("macs"),
           "effective_config": {"include_match_resolved": bool(match_spec), "insecure": insecure},
           "listen": d.get("listenaddress", []), "ports": d.get("port", []),
           "permitrootlogin": first("permitrootlogin"), "allowtcpforwarding": first("allowtcpforwarding"),
           "allowstreamlocalforwarding": first("allowstreamlocalforwarding"), "x11forwarding": first("x11forwarding"),
           "gatewayports": first("gatewayports"), "restricted_users": bool(first("allowusers") or first("allowgroups"))}
    lim = [] if match_spec else ["Match blocks not evaluated (no --match-spec): include_match_resolved=False"]
    lim.append("covers ONLY the sshd instance %s; other sshd instances on this machine need their own record" % inst)
    return record(store, server, "server.config", "sshd -T", sc, res, "OK", limitations=lim, config_hash=digest(d), inputs=inputs)


def collect_listeners(store, server):
    ls, err = inventory.ssh_listeners(do_probe=True)
    if ls is None:
        return record(store, server, "paths.listening", "ss -ltnp + ssh banner", {}, {}, "FAILED", limitations=[err])
    uni = inventory.unix_listener_count()
    res = {"listeners": ls, "unix_listener_count": uni, "namespace": "this machine's current network namespace"}
    return record(store, server, "paths.listening", "ss -ltnp + ssh-keyscan banner + classical-KEX probe", {}, res, "OK",
                  limitations=["only the CURRENT network namespace is visible: containers, other namespaces, NAT, cloud firewall, VPN and console are not",
                               "Unix-domain sockets are counted, not classified (SSH over a socket is not detected)",
                               "process names are hints only; a listener is SSH only if it answers with an SSH banner"],
                  config_hash=digest([(l["host"], l["port"], l.get("is_ssh")) for l in ls]),
                  inputs={"cmds": [["ss", "-H", "-ltn"]]})


def parse_version(s):
    """'OpenSSH_9.9p2, ...' -> '9.9p2' (the portable suffix matters: 9.9p1 and 9.9p2 differ in security)."""
    m = re.search(r"OpenSSH_(\d+\.\d+(?:p\d+)?)", s or "")
    return m.group(1) if m else None


def collect_software(store, server, today=None, advisories=None):
    """CLIENT and every running SERVER are judged separately. version_ok is True only if all of them are patched according to
    COMPLETE and RECENT advisory data (advisory.component_status); a version above the policy minimum is not enough."""
    import advisory
    db = pe.load_db()
    mn = db["policy"].get("min_openssh", "10.0")
    p = subprocess.run(["ssh", "-V"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    cv = parse_version(p.stderr + p.stdout)
    cpath = os.path.realpath(shutil.which("ssh") or "")
    mgr, pkg = inventory.owner_package(cpath) if cpath else (None, None)
    pkg_ver = pkg.split(" ", 1)[1] if pkg and " " in pkg else None

    def judge(role, ver, mgr, pkgv):
        if ver is None:
            return None, "version unknown"
        origin = "distro" if mgr else None
        if advisory.compare(ver, mn) < 0:
            return False, "below policy minimum"
        st, why = advisory.component_status(role, ver, origin, pkgv, today, advisories)
        return {"patched": True, "vulnerable": False, "unknown": None}[st], "%s: %s" % (st, "; ".join(why)[:200])
    cok, cwhy = judge("client", cv, mgr, pkg_ver)
    client = {"version": cv, "package": pkg, "binary_sha256": inventory.file_sha256(cpath) if cpath else None, "ok": cok, "why": cwhy}
    servers, ls = [], (inventory.ssh_listeners(True)[0] or [])
    for l in ls:
        if not l.get("is_ssh"):
            continue
        ver = l.get("version")
        exe, replaced, smgr, spkgv, sha = None, None, None, None, None
        if l.get("pid"):
            exe, replaced = inventory.process_state(l["pid"])
            if exe:
                smgr, spkg = inventory.owner_package(exe)
                spkgv = spkg.split(" ", 1)[1] if spkg and " " in spkg else None
                sha = inventory.file_sha256(exe)
        sok, swhy = judge("server", ver, smgr, spkgv)
        if sok and replaced:
            sok, swhy = None, "binary replaced after the process started: restart needed, running code not proven patched"
        if sok and exe is None:
            sok, swhy = None, "running binary of this listener is not visible (other user's process): provenance not proven"
        servers.append({"host": l["host"], "port": l["port"], "version": l.get("version"), "pid_visible": bool(l.get("pid")), "running_binary_replaced": replaced,
                        "binary_sha256": sha, "ok": sok, "why": swhy})
    all_ok = [cok] + [x["ok"] for x in servers]
    version_ok = False if any(v is False for v in all_ok) else (True if servers and all(v is True for v in all_ok) else None)
    reps = [x["running_binary_replaced"] for x in servers]
    running = False if any(r is True for r in reps) else (True if servers and all(r is False for r in reps) else None)
    res = {"version_ok": version_ok, "running_matches_verified": running, "client": client, "servers": servers, "client_version": client["version"]}
    binaries = [cpath] if cpath else []
    return record(store, server, "software.version", "ssh -V; sshd banners; /proc/<pid>/exe; package owner; advisory.py",
                  {}, res, "OK" if cv else "UNKNOWN",
                  limitations=["server versions come from the banner of each listener; the OWNING package is visible only for processes of the same user",
                               "advisory verdicts need data/advisories.json with coverage 'complete' and a recent checked_on; otherwise UNKNOWN",
                               "client version never proves the server safe: they are judged separately"],
                  inputs={"binaries": binaries, "cmds": [["ssh", "-V"], ["ss", "-H", "-ltn"]]})


def collect_files(store, server, label, paths):
    """Fingerprint of configuration files that influence SSH-related operations (CI/CD workflows, deploy configs, ssh_config).
    Only the hash is stored; a later change invalidates the record."""
    return record(store, server, "files.%s" % re.sub(r"\W", "_", label), "file hashes", {"label": label}, {"count": len(paths)}, "OK",
                  limitations=["content is not analysed here, only change-detected"], inputs={"files": list(paths)})


def collect_cert_ca(store, server, role, cert):
    """`ssh-keygen -L` runs INSIDE this script on a public certificate file. The record keeps the CA signature algorithm AND a
    digest identifying THIS certificate, so it cannot later vouch for a different certificate."""
    if role not in ("host", "user"):
        raise SystemExit("role must be host or user")
    p = subprocess.run(["ssh-keygen", "-L", "-f", cert], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    f = subprocess.run(["ssh-keygen", "-l", "-f", cert], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    m = re.search(r"Signing CA: \S+ \S+ \(using ([A-Za-z0-9@._+\-]+)\)", p.stdout)
    fp = re.search(r"(SHA256:[A-Za-z0-9+/]{43})", f.stdout)
    inputs = {"files": [cert]}
    if p.returncode != 0 or not m or not fp:
        return record(store, server, "cert.%s.ca_sig" % role, "ssh-keygen -L", {}, {}, "UNKNOWN", inputs=inputs,
                      limitations=["CA signature algorithm or certificate identity not printed by this ssh-keygen: not proven"])
    cid = hashlib.sha256(fp.group(1).encode()).hexdigest()[:16]
    return record(store, server, "cert.%s.ca_sig" % role, "ssh-keygen -L (public cert only)", {}, {"ca_sig": m.group(1), "cert_id": cid}, "OK", inputs=inputs,
                  limitations=["CA key TYPE is not the signature algorithm; this is the algorithm recorded in the certificate",
                               "valid only for the certificate with this cert_id"])


def collect_measures(store, server):
    """Compensating measures that CAN be proven automatically, from the newest sshd -T / listener records of this machine."""
    ents, err = Ledger(store, "evidence").read()
    svs, ls = instances(ents, server), latest(ents, "paths.listening", server)
    if err or not svs or not ls:
        return [record(store, server, "measure.none", "derived", {}, {}, "UNKNOWN", limitations=["need fresh server.config and paths.listening records"])]
    ssh_ls = [l for l in ls["result"]["listeners"] if l.get("is_ssh")]
    allports = {p for sv in svs for p in sv["result"].get("ports", [])}
    private = lambda h: bool(re.match(r"(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|f[cd][0-9a-f]{2}:|\[?::1)", h.strip("[]")))
    listen_ok = all(private(x.rpartition(" ")[0] or x.rpartition(":")[0]) for sv in svs for x in sv["result"].get("listen", [])) and all(sv["result"].get("listen") for sv in svs)
    measures = {"no_public_exposure": not [l for l in ssh_ls if l["exposure"] == "public"] and all(str(l["port"]) in allports for l in ssh_ls),
                "internal_bind_only": listen_ok,
                "forwarding_disabled": all(sv["result"].get("allowtcpforwarding") == "no" and sv["result"].get("allowstreamlocalforwarding") == "no"
                                           and sv["result"].get("gatewayports") == "no" for sv in svs),
                "least_privilege_user": all(sv["result"].get("permitrootlogin") == "no" and sv["result"].get("restricted_users") is True for sv in svs)}
    inp = {"files": [f for sv in svs for f in (sv.get("inputs") or {}).get("files", [])], "binaries": [b for sv in svs for b in (sv.get("inputs") or {}).get("binaries", [])],
           "cmds": (ls.get("inputs") or {}).get("cmds", [])}
    out = []
    for m, ok in measures.items():
        out.append(record(store, server, "measure.%s" % m, "derived from sshd -T (all known instances) + listener inventory", {}, {"holds": ok}, "OK" if ok else "FAILED",
                          limitations=["a firewall outside this host is not visible", "only the sshd instances with a server.config record are considered"],
                          config_hash=digest([sv.get("config_hash") for sv in svs]), inputs=inp))
    return out


# ---------------------------------------------------------------- trust object used by the policy engine
class Trust:
    """Verifies consent / evidence references for validate_exception (the `ledger` argument of the engine)."""

    def __init__(self, store, today=None):
        self.store = store
        self.today = pe.parse_day(today) if today else datetime.date.today()
        self.consents, self.cerr = Ledger(store, "consents").read()
        self.evid, self.eerr = Ledger(store, "evidence").read()

    @property
    def ok(self):
        return self.cerr is None and self.eerr is None

    def _get(self, entries, cid):
        for e in entries:
            if e["body"].get("id") == cid:
                return e["body"]
        return None

    @staticmethod
    def exception_digest(exc):
        keys = ("algorithm", "scope", "service", "access_path", "operations", "reason", "risk_assessment", "expires", "approved_on", "removal_plan",
                "instance", "plan_hash", "plan_record", "exposure", "grants", "principal", "route")
        return digest({k: exc.get(k) for k in keys})

    def exception_consent_ok(self, cid, exc):
        if self.cerr:
            return False, self.cerr
        c = self._get(self.consents, cid) if isinstance(cid, str) else None
        if not c or c.get("kind") != "exception":
            return False, "no such exception consent in the ledger"
        if c["payload"].get("digest") != self.exception_digest(exc):
            return False, "exception was changed after the user approved it (digest mismatch): approval void"
        if c.get("granted_on") != exc.get("approved_on"):
            return False, "issue date does not match the consent date"
        if pe.parse_day(c["granted_on"]) > self.today:
            return False, "consent is dated in the future"
        return True, "ok"

    def decline_ok(self, cid, measure, exc):
        c = self._get(self.consents, cid) if isinstance(cid, str) and not self.cerr else None
        return bool(c and c.get("kind") == "decline" and c["payload"].get("measure") == measure
                    and c["payload"].get("digest") == self.exception_digest(exc))

    def public_consent_ok(self, cid, exc, today):
        c = self._get(self.consents, cid) if isinstance(cid, str) and not self.cerr else None
        return bool(c and c.get("kind") == "public_exposure" and c["payload"].get("digest") == self.exception_digest(exc))

    def evidence_ok(self, eid, measure, server):
        e = self._get(self.evid, eid) if isinstance(eid, str) and not self.eerr else None
        return bool(e and e["kind"] == "automatic" and e["status"] == "OK" and e["check"] == "measure.%s" % measure
                    and e["scope"].get("server") == server and e["expires_at"] >= iso(now()))

    def measure_attestation_ok(self, cid, measure, server):
        c = self._get(self.consents, cid) if isinstance(cid, str) and not self.cerr else None
        return bool(c and c.get("kind") == "measure_attestation" and c["payload"].get("measure") == measure
                    and c["payload"].get("server") == server and c.get("expires_on", "0") >= self.today.isoformat())

    def node_bound(self, server, here):
        """The USER bound this alias to THIS machine (consent.py grant bind-node). Two aliases on one node, or no binding -> False."""
        if not here:
            return False
        day = self.today.isoformat()
        ok = lambda b: b.get("kind") == "node_binding" and b["payload"].get("node") == here and b.get("expires_on", "0") >= day \
            and pe.parse_day(b["granted_on"]) <= self.today
        bs = [e["body"] for e in self.consents if ok(e["body"])]
        return any(b["payload"].get("server") == server for b in bs) and all(b["payload"].get("server") == server for b in bs)

    def current_plan(self, server):
        """Newest plan.set record (the plan epoch). Going back to an old plan hash creates a NEW record, so old approvals stay void."""
        for e in reversed(self.evid):
            b = e["body"]
            if b.get("kind") == "automatic" and b["check"] == "plan.set" and b["scope"].get("server") == server and b["status"] == "OK":
                return b
        return None

    def attestation(self, name, server, ttl_ok=True):
        """Latest valid USER attestation `name` for `server`, or None."""
        for e in reversed(self.consents):
            b = e["body"]
            if b.get("kind") == "attestation" and b["payload"].get("name") == name and b["payload"].get("server") == server \
                    and b.get("expires_on", "0") >= self.today.isoformat() and pe.parse_day(b["granted_on"]) <= self.today:
                return b
        return None


def newest(entries, check, server, transport=None, instance=None):
    """Newest record for the check regardless of its status (a FAILED record is never hidden behind an older OK)."""
    for e in reversed(entries):
        b = e["body"]
        if b.get("kind") == "automatic" and b["check"] == check and b["scope"].get("server") == server \
                and (transport is None or b["scope"].get("transport") == transport) and (instance is None or b["scope"].get("instance") == instance):
            return b
    return None


def usable(b, at=None):
    """OK, unexpired and not dated in the future (a forged future timestamp would outlive any TTL)."""
    t = at or now()
    return bool(b) and b["status"] == "OK" and b["expires_at"] >= iso(t) and b["executed_at"] <= iso(t + datetime.timedelta(seconds=ANCHOR_SKEW))


def latest(entries, check, server, transport=None, at=None):
    """Newest record for the check; it must itself be usable (a newer FAILED record is not shadowed by an older OK one)."""
    b = newest(entries, check, server, transport)
    return b if usable(b, at) else None


def instances(entries, server, at=None):
    """Newest usable server.config record of EACH sshd instance of this server."""
    seen, out = set(), []
    for e in reversed(entries):
        b = e["body"]
        if b.get("kind") == "automatic" and b["check"] == "server.config" and b["scope"].get("server") == server:
            inst = b["scope"].get("instance")
            if inst in seen:
                continue
            seen.add(inst)
            if usable(b, at):
                out.append(b)
    return out


def listener_path(l, instances_, connections, offered_classical):
    """One access path per SSH listener. Only evidence that belongs to THIS listener is attached."""
    host, port = l["host"], l["port"]
    inst = next((i for i in instances_ if str(port) in i["result"].get("ports", []) and _binds(i["result"].get("listen", []), host)), None)
    if l.get("classical_kex_accepted") is True:
        classical = True                       # observed on the wire: this listener accepts a classical key exchange
    elif inst is not None:
        classical = offered_classical(inst["result"]["offered"])
        if l.get("classical_kex_accepted") is False and classical:
            classical = True                   # config says classical offered; the probe contradicts only the KEX, not host/user algorithms
    else:
        classical = None                       # no evidence for this listener's configuration: UNKNOWN, never inherited from another instance
    local = l["exposure"] == "loopback"
    conn = next((c["result"] for c in connections if c["scope"].get("dest_port") == port), None)
    return {"name": "listener-%s-%d" % (re.sub(r"\W", "_", host), port), "classical": classical, "public": l["exposure"] == "public",
            "reachable_outside_tunnel": not local, "ipv6_open": ":" in host and not local, "via_tunnel": False, "algorithm": None,
            "connection": conn if classical is False else None, "instance": inst["scope"]["instance"] if inst else None}


def _binds(listen, host):
    """Does the sshd instance's ListenAddress list cover this actual listener address?"""
    if not listen:
        return False
    for x in listen:
        a = x.rpartition(":")[0].strip("[]") if x.count(":") else x
        a = a.rsplit(" ", 1)[0] if " " in a else a
        if a in ("0.0.0.0", "::", "*", host):
            return True
    return False


def assemble(store, server, today=None, closing_last_access=None, fresh=None):
    """Build policy-engine input ONLY from verified records that (1) are unexpired and not future-dated, (2) were produced on THE
    machine the user bound to this server alias, and (3) still match the CURRENT state of what they were derived from
    (files, binaries, listener table, ssh -G). A changed input invalidates the record. Returns (evidence, trusted, trust).

    `fresh` recomputes an inputs fingerprint; tests may inject it, production always uses current_inputs_hash."""
    fresh = fresh or current_inputs_hash
    tr = Trust(store, today)
    ev = {"schema": 3, "server": server, "environment": None, "sources_checked": pe.load_db()["policy"].get("sources_checked"),
          "exceptions": [], "closing_last_access": closing_last_access}
    if not tr.ok:
        return ev, False, tr
    here = node_id(store)
    bound = tr.node_bound(server, here)
    ev["evidence_notes"] = {"node_bound": bound, "stale": []}

    def good(b):
        if b is None:
            return None
        if not bound or b["scope"].get("node") != here:
            return None
        ih = b.get("inputs_hash")
        if ih is None or fresh(b.get("inputs")) != ih:
            ev["evidence_notes"]["stale"].append(b["check"])
            return None
        return b

    def get(check, transport=None):
        return good(latest(tr.evid, check, server, transport))
    env = tr.attestation("environment", server)
    ev["environment"] = env["payload"].get("value") if env else None
    prim = get("connection.primary", "primary")
    if prim:
        ev["connection"] = dict(prim["result"])
        for k, cc in (("host", "cert.host.ca_sig"), ("user", "cert.user.ca_sig")):
            r = get(cc)
            cert = ev["connection"].get("%s_cert" % k)
            if r and isinstance(cert, dict) and cert.get("present") is True and cert.get("cert_id") and r["result"].get("cert_id") == cert.get("cert_id"):
                cert["ca_sig"] = r["result"].get("ca_sig")      # only when the CA record is about THIS very certificate
    cl, ls, sw = get("client.config"), get("paths.listening"), get("software.version")
    for k in ("deployment", "backup"):
        b = get("connection.%s" % k, k)
        if b:
            fb = False if tr.attestation("no_classical_fallback:%s" % k, server) else None
            port = b["scope"].get("dest_port")
            if ls and port is not None and any(l.get("is_ssh") and l["port"] == port and l.get("classical_kex_accepted") is True for l in ls["result"]["listeners"]):
                fb = True       # the user said "no fallback" but the endpoint was observed accepting a classical key exchange: the observation wins
            ev[k] = dict(b["result"], fallback_to_classical=fb, supports_pq=True)
    insts = [i for i in (good(i) for i in instances(tr.evid, server)) if i]
    if cl:
        ev.update(cl["result"])
    if len(insts) == 1:
        ev["offered"] = insts[0]["result"].get("offered")
        ev["effective_config"] = insts[0]["result"].get("effective_config")
    elif len(insts) > 1:      # several sshd instances: the strictest view, so one safe instance cannot vouch for another
        off = {k: sorted({n for i in insts for n in (i["result"].get("offered") or {}).get(k, [])}) for k in ("kex", "host_sig", "user_sig")}
        ev["offered"] = off
        ev["effective_config"] = {"include_match_resolved": all((i["result"].get("effective_config") or {}).get("include_match_resolved") for i in insts),
                                  "insecure": sorted({x for i in insts for x in (i["result"].get("effective_config") or {}).get("insecure", [])})}
    if sw:
        ev["software"] = {k: sw["result"].get(k) for k in ("version_ok", "running_matches_verified")}      # missing -> None -> UNKNOWN, never a crash
    if ls:
        db = pe.load_db()
        offered_classical = lambda o: any(pe.pq_safe(n, db, k) is not True for k in pe.CORE for n in o.get(k, [])) or not o.get("kex")
        conns = [e["body"] for e in tr.evid if e["body"].get("kind") == "automatic" and e["body"]["check"].startswith("connection.")
                 and e["body"]["scope"].get("server") == server and usable(e["body"]) and good(e["body"])]
        paths = [listener_path(l, insts, conns, offered_classical) for l in ls["result"]["listeners"] if l.get("is_ssh")]
        fw6 = bool(tr.attestation("firewall_ipv6_verified", server))
        for p in paths:
            p["ipv6_firewalled"] = fw6
        if not paths:
            paths = [{"name": "no-ssh-listener-visible", "classical": False, "public": False, "reachable_outside_tunnel": False, "ipv6_open": False,
                      "ipv6_firewalled": fw6, "via_tunnel": False, "algorithm": None, "connection": ev.get("connection")}]
        ev["access_paths"] = paths
        ev["paths_proof"] = {"listeners_ipv4": True, "listeners_ipv6": True,
                             "firewall_ipv4": bool(tr.attestation("firewall_ipv4_verified", server)),
                             "firewall_ipv6": fw6,
                             "other_paths_user_confirmed": bool(tr.attestation("other_paths_confirmed", server))}
    ev["recovery"] = True if tr.attestation("recovery_verified", server) else None
    ev["exceptions"] = []
    for e in tr.consents:
        c = e["body"]
        exc = (c.get("payload") or {}).get("exception")
        if c.get("kind") != "exception" or not isinstance(exc, dict) or (exc.get("scope") or {}).get("server") != server:
            continue
        exc = dict(exc, consent_id=c["id"], compensating={})
        dg = tr.exception_digest(exc)
        for m in pe.load_db()["policy"]["required_compensating"]:
            newest_rec = newest(tr.evid, "measure.%s" % m, server)
            dec = next((x["body"]["id"] for x in tr.consents if x["body"].get("kind") == "decline"
                        and x["body"]["payload"].get("measure") == m and x["body"]["payload"].get("digest") == dg), None)
            att = next((x["body"]["id"] for x in tr.consents if x["body"].get("kind") == "measure_attestation"
                        and x["body"]["payload"].get("measure") == m and x["body"]["payload"].get("server") == server), None)
            if newest_rec is not None and newest_rec["status"] != "OK":
                exc["compensating"][m] = {"evidence_id": newest_rec["id"]}      # a measure that stopped holding is not rescued by an older attestation
            elif newest_rec is not None and good(newest_rec) and usable(newest_rec):
                exc["compensating"][m] = {"evidence_id": newest_rec["id"]}
            elif att:
                exc["compensating"][m] = {"attestation_consent_id": att}
            elif dec:
                exc["compensating"][m] = {"decline_consent_id": dec}
        pub = next((x["body"]["id"] for x in tr.consents if x["body"].get("kind") == "public_exposure"
                    and x["body"]["payload"].get("digest") == dg), None)
        if pub:
            exc["public_exposure_consent_id"] = pub
        exc["public_exposure"] = bool(c["payload"].get("public_exposure"))
        ev["exceptions"].append(exc)
    return ev, True, tr


def summary(store, server):
    tr = Trust(store)
    lines = []
    if not tr.ok:
        return "LEDGER BROKEN: %s %s\n" % (tr.cerr, tr.eerr)
    for e in tr.evid:
        b = e["body"]
        if b["scope"].get("server") == server:
            lines.append("AUTOMATIC %-22s %-8s executed=%s expires=%s limitations=%d" % (b["check"], b["status"], b["executed_at"], b["expires_at"], len(b["limitations"])))
    for e in tr.consents:
        b = e["body"]
        lines.append("USER-CONFIRMED %-10s granted=%s" % (b["kind"], b["granted_on"]))
    return "\n".join(lines) + "\n"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd")
    ap.add_argument("--store", default=".ssh-security")
    ap.add_argument("--server")
    ap.add_argument("--dest")
    ap.add_argument("--name", default="primary")
    ap.add_argument("--ssh-config")
    ap.add_argument("--match-spec")
    ap.add_argument("--sshd-config")
    ap.add_argument("--role")
    ap.add_argument("--cert")
    ap.add_argument("--ssh-option", action="append", default=[])
    ap.add_argument("--label")
    ap.add_argument("--path", action="append", default=[])
    ap.add_argument("--hash")
    a = ap.parse_args(argv)
    if a.cmd == "verify":
        for n in ("evidence", "consents"):
            _, err = Ledger(a.store, n).read()
            print("%s: %s" % (n, err or "ok"))
        return 0
    if not a.server:
        ap.error("--server required")
    if a.cmd == "plan-set" and not a.hash:
        ap.error("--hash required")
    if a.cmd == "show":
        sys.stdout.write(summary(a.store, a.server)); return 0
    fn = {"collect-connection": lambda: collect_connection(a.store, a.server, a.dest, a.name, a.ssh_config, a.ssh_option),
          "collect-client": lambda: collect_client(a.store, a.server, a.dest, a.ssh_config),
          "collect-sshd": lambda: collect_sshd(a.store, a.server, a.match_spec, a.sshd_config),
          "collect-listeners": lambda: collect_listeners(a.store, a.server),
          "collect-software": lambda: collect_software(a.store, a.server),
          "collect-measures": lambda: collect_measures(a.store, a.server)[-1],
          "collect-cert-ca": lambda: collect_cert_ca(a.store, a.server, a.role, a.cert),
          "collect-files": lambda: collect_files(a.store, a.server, a.label or "files", a.path),
          "plan-set": lambda: record(a.store, a.server, "plan.set", "workflow plan", {}, {"plan_hash": a.hash}, "OK", ttl=24 * 3600,
                                     limitations=["a new plan record voids every earlier approval, also when the plan hash returns to an old value"])}.get(a.cmd)
    if not fn:
        ap.error("unknown command")
    b = fn()
    print("%s %s status=%s limitations=%d" % (b["id"], b["check"], b["status"], len(b["limitations"])))
    return 0 if b["status"] == "OK" else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
