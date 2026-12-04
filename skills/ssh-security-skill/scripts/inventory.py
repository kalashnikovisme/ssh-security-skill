#!/usr/bin/env python3
"""Local SSH inventory: which SSH services are REALLY listening, and what runs them (stdlib only, no socket module).

Rules:
  * a listener is SSH because it answers with an SSH banner, never because of its process name, port number, unit name or
    config path. Discovery starts from the kernel's listener table (`ss`), not from a config file.
  * every SSH listener is its own object. Evidence about one listener/instance is never applied to another.
  * probing is limited to addresses of THIS machine taken from `ss` (a wildcard bind is probed on loopback). Only the banner
    and, for the downgrade test, the fact whether a classical-only key exchange is accepted are kept.
  * Unix-domain sockets, other network namespaces and containers are NOT visible from here: they are reported as such, so
    the policy engine ends in UNKNOWN unless the user attests them.
"""
import hashlib
import os
import re
import subprocess

ADDR_RE = re.compile(r"^(?P<host>\[[0-9a-fA-F:%.\w]+\]|[^:]+):(?P<port>\d+)$")
BANNER_RE = re.compile(r"SSH-2\.0-([A-Za-z0-9._+\-]+?)(?:[ _]([A-Za-z0-9._+\-]+))?(?: ([^\r\n]*))?$", re.M)
OPENSSH_RE = re.compile(r"OpenSSH_(\d+\.\d+(?:p\d+)?)")


def _run(argv, timeout=10):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None


def tcp_listeners():
    """[{host, port, pid, comm}]. pid/comm only for processes of the same user (kernel hides the rest)."""
    p = _run(["ss", "-H", "-ltnp"])
    if not p or p.returncode != 0:
        return None
    out = []
    for line in p.stdout.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        m = ADDR_RE.match(cols[3])
        if not m:
            continue
        host = m.group("host").strip("[]").split("%")[0]
        pid = comm = None
        um = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if um:
            comm, pid = um.group(1), int(um.group(2))
        out.append({"host": host, "port": int(m.group("port")), "pid": pid, "comm": comm})
    return out


def unix_listener_count():
    p = _run(["ss", "-H", "-lx"])
    return None if not p or p.returncode != 0 else len(p.stdout.splitlines())


def probe_address(host):
    if host in ("0.0.0.0", "*", ""):
        return "127.0.0.1"
    if host == "::":
        return "::1"
    return host


def banner(host, port):
    """SSH identification string of the listener, or None. Uses ssh-keyscan; its key output is discarded."""
    p = _run(["ssh-keyscan", "-T", "3", "-p", str(port), probe_address(host)], timeout=8)
    if not p:
        return None
    m = re.search(r"^# \S+ (SSH-2\.0-\S+(?: [^\r\n]*)?)$", p.stderr + "\n" + p.stdout, re.M)
    return m.group(1) if m else None


def parse_banner(b):
    """-> {'product', 'version'} ; version tuple only for OpenSSH."""
    m = OPENSSH_RE.search(b or "")
    if not m:
        return {"product": "unknown" if b else None, "version": None, "text": None}
    return {"product": "OpenSSH", "version": m.group(1), "text": m.group(0)}


CLASSICAL_KEX = "curve25519-sha256"


def classical_kex_accepted(host, port):
    """True/False/None: does this listener complete a key exchange when the client offers ONLY a classical KEX?
    Runs the local ssh client with no authentication; only the KEX outcome is kept (debug text is discarded)."""
    argv = ["ssh", "-vv", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=4",
            "-o", "PreferredAuthentications=none", "-o", "KexAlgorithms=%s" % CLASSICAL_KEX, "-F", "/dev/null",
            "-p", str(port), "-l", "probe", probe_address(host), "true"]
    p = _run(argv, timeout=12)
    if not p:
        return None
    t = p.stderr
    if re.search(r"kex: algorithm: %s" % CLASSICAL_KEX, t) and re.search(r"(SSH2_MSG_NEWKEYS|kex_derive_keys|expecting SSH2_MSG_NEWKEYS)", t):
        return True
    if re.search(r"no matching key exchange method found|Unable to negotiate", t):
        return False
    return None


def exposure(host):
    h = host.lower()
    if h.startswith("127.") or h == "::1":
        return "loopback"
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)", h):
        return "internal"
    return "public"


def _probe_one(l, do_probe):
    rec = {"host": l["host"], "port": l["port"], "exposure": exposure(l["host"]), "pid": l["pid"], "comm": l["comm"],
           "banner": False, "is_ssh": False}
    b = banner(l["host"], l["port"]) if do_probe else None
    if b:
        rec.update(parse_banner(b))
        rec.update({"banner": True, "is_ssh": True, "classical_kex_accepted": classical_kex_accepted(l["host"], l["port"])})
    elif l["comm"] and "ssh" in l["comm"].lower():
        rec["is_ssh"] = True            # process name only HINTS; banner unreadable -> unverified SSH
    return rec


def ssh_listeners(do_probe=True):
    """Every listener that answers with an SSH banner (plus listeners whose banner could not be read: they stay UNVERIFIED).
    Probes run in parallel: a machine with many unrelated listeners must not take minutes."""
    from concurrent.futures import ThreadPoolExecutor
    ls = tcp_listeners()
    if ls is None:
        return None, "ss failed"
    uniq, seen = [], set()
    for l in ls:
        if (l["host"], l["port"]) not in seen:
            seen.add((l["host"], l["port"]))
            uniq.append(l)
    with ThreadPoolExecutor(max_workers=16) as ex:
        return list(ex.map(lambda l: _probe_one(l, do_probe), uniq)), None


# ------------------------------------------------------------------ software
def file_sha256(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def owner_package(path):
    """(manager, 'name version') that OWNS the file, or (None, None)."""
    for argv, mgr in ((["pacman", "-Qo", "-q", path], "pacman"), (["dpkg", "-S", path], "dpkg"), (["rpm", "-qf", path], "rpm")):
        p = _run(argv, 5)
        if not p or p.returncode != 0 or not p.stdout.strip():
            continue
        pkg = p.stdout.strip().split(":")[0].split()[0]
        q = {"pacman": ["pacman", "-Q", pkg], "dpkg": ["dpkg-query", "-W", "-f=${Package} ${Version}", pkg], "rpm": ["rpm", "-q", pkg]}[mgr]
        r = _run(q, 5)
        if r and r.returncode == 0 and r.stdout.strip():
            txt = r.stdout.strip()
            if mgr == "rpm":
                return mgr, txt
            return mgr, txt if " " in txt else "%s %s" % (pkg, txt)
        return mgr, pkg
    return None, None


def process_state(pid):
    """(exe_path, replaced_on_disk) for a readable pid, else (None, None)."""
    try:
        exe = os.readlink("/proc/%d/exe" % pid)
    except OSError:
        return None, None
    replaced = exe.endswith(" (deleted)")
    path = exe[:-10] if replaced else exe
    try:
        if not replaced and os.stat("/proc/%d" % pid).st_mtime < os.stat(path).st_mtime - 1:
            replaced = True          # binary on disk is newer than the process: restart needed
    except OSError:
        pass
    return path, replaced
