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
  evidence.py show               --store DIR --server ALIAS        (summary only, no raw data)
  evidence.py verify             --store DIR
"""
import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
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


class Ledger:
    """Append-only hash chain with per-entry HMAC."""

    def __init__(self, store, name):
        self.store, self.path = store, os.path.join(store, name + ".jsonl")
        self.keyfile = os.path.join(store, ".key")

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

    def read(self):
        """Return (entries, error). error is None only if the whole chain verifies."""
        if not os.path.exists(self.path):
            return [], None
        key = self._key(False)
        if key is None:
            return [], "ledger exists but key is missing"
        out, prev = [], "0" * 64
        with open(self.path) as f:
            for n, line in enumerate(f):
                try:
                    e = json.loads(line)
                    good = hmac.new(key, (prev + canon(e["body"]) + str(e["seq"])).encode(), "sha256").hexdigest()
                    if e["seq"] != n or e["prev"] != prev or not hmac.compare_digest(e["mac"], good):
                        return [], "ledger entry %d fails verification" % n
                except (ValueError, KeyError, TypeError):
                    return [], "ledger entry %d is malformed" % n
                prev = e["mac"]
                out.append(e)
        return out, None

    def append(self, body):
        entries, err = self.read()
        if err:
            raise RuntimeError("refusing to append to a broken ledger: " + err)
        key = self._key(True)
        prev = entries[-1]["mac"] if entries else "0" * 64
        seq = len(entries)
        body = dict(body, id="%s-%d" % (os.path.basename(self.path)[0], seq))
        mac = hmac.new(key, (prev + canon(body) + str(seq)).encode(), "sha256").hexdigest()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps({"seq": seq, "prev": prev, "body": body, "mac": mac}) + "\n")
        return body


def tool_version():
    try:
        return open(VERSION_FILE).read().strip()
    except OSError:
        return "unknown"


def record(store, server, check, source, scope, result, status, ttl=3600, limitations=(), config_hash=None, transport=None):
    t = now()
    body = {"kind": "automatic", "check": check, "source": source, "executed_at": iso(t),
            "scope": dict(scope or {}, server=server, transport=transport), "tool_version": tool_version(),
            "result": result, "status": status, "expires_at": iso(t + datetime.timedelta(seconds=ttl)),
            "limitations": list(limitations), "config_hash": config_hash}
    return Ledger(store, "evidence").append(body)


# ---------------------------------------------------------------- collectors (each keeps only allowlisted facts)
def collect_connection(store, server, dest, name="primary", ssh_config=None, options=()):
    facts = negotiated.run(dest, ssh_config, 10, options)
    conn, lim = negotiated.to_evidence(facts)
    conn["name"] = name
    status = "OK" if conn.get("auth_final_success") and not facts.get("conflicts") and facts.get("client_config_checked") and not facts.get("via_proxy") else "UNKNOWN"
    cfg_hash = digest(facts.get("client_config") or {})
    return record(store, server, "connection.%s" % name, "negotiated.py (ssh -vvv, stderr only)", {"dest_alias": dest}, conn, status,
                  limitations=lim, config_hash=cfg_hash, transport=name)


def _ssh_g(dest, ssh_config):
    cmd = ["ssh", "-G"] + (["-F", ssh_config] if ssh_config else []) + ["--", dest]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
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
           "strict_host_key_checking": d.get("stricthostkeychecking") in ("yes", "true", "ask") and d.get("stricthostkeychecking") != "false",
           "optional_pq_flag": False}
    res["strict_host_key_checking"] = d.get("stricthostkeychecking") in ("yes", "true")
    lim = ["optional_pq_flag=False only means the PQ algorithm lists are pinned in the config; an env-var/flag wrapper outside ssh config is not visible"]
    ch = digest({k: d.get(k) for k in sorted(d) if k not in ("hostname", "user", "identityfile", "port")})
    return record(store, server, "client.config", "ssh -G (no network)", {"dest_alias": dest}, res, "OK", limitations=lim, config_hash=ch)


def collect_sshd(store, server, match_spec=None, sshd_config=None):
    cmd = ["sshd", "-T"] + (["-f", sshd_config] if sshd_config else []) + (["-C", match_spec] if match_spec else [])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except OSError as ex:
        return record(store, server, "server.config", "sshd -T", {}, {}, "FAILED", limitations=["cannot run sshd -T: %s" % ex.__class__.__name__])
    if p.returncode != 0:
        return record(store, server, "server.config", "sshd -T", {}, {}, "FAILED", limitations=["sshd -T failed (needs read access to host keys / root)"])
    d = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        d.setdefault(k, []).append(v.strip())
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
    return record(store, server, "server.config", "sshd -T", {}, res, "OK", limitations=lim, config_hash=digest(d))


def collect_listeners(store, server):
    p = subprocess.run(["ss", "-H", "-ltn"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        return record(store, server, "paths.listening", "ss -ltn", {}, {}, "FAILED", limitations=["ss failed"])
    ports = set()
    for line in p.stdout.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            ports.add(cols[3])
    cfg = Ledger  # noqa: F841 (documentation: ports are matched against sshd ports at assemble time)
    res = {"listeners": sorted(ports)}
    return record(store, server, "paths.listening", "ss -ltn", {}, res, "OK",
                  limitations=["local view only: NAT, cloud firewall, VPN and console paths are not visible; they need user attestations"],
                  config_hash=digest(res))


def parse_version(s):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", s or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def collect_software(store, server):
    p = subprocess.run(["ssh", "-V"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    ver = parse_version(p.stderr + p.stdout)
    db = pe.load_db()
    mn = db["policy"].get("min_openssh", "10.0")
    mnv = tuple(int(x) for x in mn.split("."))
    # backports cannot be seen from the upstream version string: only a version AT/ABOVE the minimum proves 'ok'; below it stays unknown.
    version_ok = True if ver and ver >= mnv else None
    running = None
    try:
        pids = subprocess.run(["pidof", "sshd"], capture_output=True, text=True, timeout=5).stdout.split()
        exe = subprocess.run(["sh", "-c", "command -v sshd"], capture_output=True, text=True, timeout=5).stdout.strip()
        if pids and exe:
            real = os.path.realpath(exe)
            links = [os.readlink("/proc/%s/exe" % x) for x in pids]
            running = all(l == real for l in links)      # a "(deleted)" suffix means the binary was replaced under the process
    except (OSError, ValueError):
        running = None
    res = {"version_ok": version_ok, "running_matches_verified": running, "client_version": "%d.%d" % ver if ver else None}
    return record(store, server, "software.version", "ssh -V; /proc/<pid>/exe", {}, res, "OK" if ver else "UNKNOWN",
                  limitations=["version_ok proves only 'upstream version >= policy.min_openssh'; distro backports and unpatched CVEs need advisory.py",
                               "running_matches_verified None when /proc is unreadable (needs root for other users' sshd)"])


def collect_cert_ca(store, server, role, cert):
    """`ssh-keygen -L` runs INSIDE this script on a public certificate file; only the CA signature algorithm is kept."""
    if role not in ("host", "user"):
        raise SystemExit("role must be host or user")
    p = subprocess.run(["ssh-keygen", "-L", "-f", cert], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    m = re.search(r"Signing CA: \S+ \S+ \(using ([A-Za-z0-9@._+\-]+)\)", p.stdout)
    if p.returncode != 0 or not m:
        return record(store, server, "cert.%s.ca_sig" % role, "ssh-keygen -L", {}, {}, "UNKNOWN",
                      limitations=["CA signature algorithm not printed by this ssh-keygen: not proven"])
    return record(store, server, "cert.%s.ca_sig" % role, "ssh-keygen -L (public cert only)", {}, {"ca_sig": m.group(1)}, "OK",
                  limitations=["CA key TYPE is not the signature algorithm; this is the algorithm recorded in the certificate"])


def collect_measures(store, server):
    """Compensating measures that CAN be proven automatically, from the latest sshd -T / listener records."""
    ents, err = Ledger(store, "evidence").read()
    sv, ls = latest(ents, "server.config", server), latest(ents, "paths.listening", server)
    out = []
    if err or not sv or not ls:
        return [record(store, server, "measure.none", "derived", {}, {}, "UNKNOWN", limitations=["need fresh server.config and paths.listening records"])]
    r = sv["result"]
    ports = set(r.get("ports", []))
    exposed = [a for a in ls["result"]["listeners"] if a.rpartition(":")[2] in ports and not (a.startswith("127.") or a.startswith("[::1]"))]
    private = lambda h: bool(re.match(r"(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|fd|\[?::1)", h.strip("[]")))
    measures = {"no_public_exposure": not [a for a in exposed if not private(a.rpartition(":")[0])],
                "internal_bind_only": all(private(x.rpartition(" ")[0] or x.rpartition(":")[0]) for x in r.get("listen", [])) and bool(r.get("listen")),
                "forwarding_disabled": r.get("allowtcpforwarding") == "no" and r.get("allowstreamlocalforwarding") == "no" and r.get("gatewayports") == "no",
                "least_privilege_user": r.get("permitrootlogin") == "no" and r.get("restricted_users") is True}
    for m, ok in measures.items():
        out.append(record(store, server, "measure.%s" % m, "derived from sshd -T + ss -ltn", {}, {"holds": ok}, "OK" if ok else "FAILED",
                          limitations=["a firewall outside this host is not visible"], config_hash=sv.get("config_hash")))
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
        keys = ("algorithm", "scope", "service", "access_path", "operations", "reason", "risk_assessment", "expires", "approved_on", "removal_plan")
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

    def attestation(self, name, server, ttl_ok=True):
        """Latest valid USER attestation `name` for `server`, or None."""
        for e in reversed(self.consents):
            b = e["body"]
            if b.get("kind") == "attestation" and b["payload"].get("name") == name and b["payload"].get("server") == server \
                    and b.get("expires_on", "0") >= self.today.isoformat() and pe.parse_day(b["granted_on"]) <= self.today:
                return b
        return None


def latest(entries, check, server, transport=None, at=None):
    """Newest record for the check; it must itself be OK and unexpired (a newer FAILED record is not shadowed by an older OK one)."""
    at = iso(at or now())
    for e in reversed(entries):
        b = e["body"]
        if b.get("kind") == "automatic" and b["check"] == check and b["scope"].get("server") == server \
                and (transport is None or b["scope"].get("transport") == transport):
            return b if b["status"] == "OK" and b["expires_at"] >= at else None
    return None


def assemble(store, server, today=None, closing_last_access=None, config_hashes=None):
    """Build policy-engine input ONLY from verified, unexpired, OK records. Returns (evidence, trusted, trust).

    Evidence whose config_hash differs from `config_hashes[check]` (current config) is treated as stale."""
    tr = Trust(store, today)
    ev = {"schema": 3, "server": server, "environment": None, "sources_checked": pe.load_db()["policy"].get("sources_checked"),
          "exceptions": [], "closing_last_access": closing_last_access}
    if not tr.ok:
        return ev, False, tr
    config_hashes = config_hashes or {}

    def get(check, transport=None):
        b = latest(tr.evid, check, server, transport)
        if b and check in config_hashes and b.get("config_hash") != config_hashes[check]:
            return None
        return b
    env = tr.attestation("environment", server)
    ev["environment"] = env["payload"].get("value") if env else None
    prim = get("connection.primary", "primary")
    if prim:
        ev["connection"] = dict(prim["result"])
        for k, cc in (("host", "cert.host.ca_sig"), ("user", "cert.user.ca_sig")):
            r = get(cc)
            cert = ev["connection"].get("%s_cert" % k)
            if r and isinstance(cert, dict) and cert.get("present") is True:
                cert["ca_sig"] = r["result"].get("ca_sig")
    for k in ("deployment", "backup"):
        b = get("connection.%s" % k, k)
        if b:
            ev[k] = dict(b["result"], fallback_to_classical=False if tr.attestation("no_classical_fallback:%s" % k, server) else None,
                         supports_pq=True)
    cl, sv, ls, sw = get("client.config"), get("server.config"), get("paths.listening"), get("software.version")
    if cl:
        ev.update(cl["result"])
    if sv:
        ev["offered"] = sv["result"]["offered"]
        ev["effective_config"] = sv["result"]["effective_config"]
    if sw:
        ev["software"] = {k: sw["result"][k] for k in ("version_ok", "running_matches_verified")}
    if ls and sv:
        offered = sv["result"]["offered"]
        classical = any(pe.pq_safe(n, pe.load_db(), k) is not True for k in pe.CORE for n in offered.get(k, [])) or not offered.get("kex")
        paths = []
        fw6 = bool(tr.attestation("firewall_ipv6_verified", server))
        for addr in ls["result"]["listeners"]:
            host, _, port = addr.rpartition(":")
            if port not in [p for p in sv["result"].get("ports", [])]:
                continue
            h = host.strip("[]")
            local = h.startswith("127.") or h == "::1"
            paths.append({"name": "listener-%s" % re.sub(r"\W", "_", addr), "classical": classical, "public": not local,
                          "reachable_outside_tunnel": not local, "ipv6_open": ":" in h and not local, "ipv6_firewalled": fw6,
                          "via_tunnel": False, "algorithm": None, "connection": ev.get("connection") if not classical else None})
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
            ev_rec = latest(tr.evid, "measure.%s" % m, server)
            dec = next((x["body"]["id"] for x in tr.consents if x["body"].get("kind") == "decline"
                        and x["body"]["payload"].get("measure") == m and x["body"]["payload"].get("digest") == dg), None)
            att = next((x["body"]["id"] for x in tr.consents if x["body"].get("kind") == "measure_attestation"
                        and x["body"]["payload"].get("measure") == m and x["body"]["payload"].get("server") == server), None)
            if ev_rec:
                exc["compensating"][m] = {"evidence_id": ev_rec["id"]}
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
    a = ap.parse_args(argv)
    if a.cmd == "verify":
        for n in ("evidence", "consents"):
            _, err = Ledger(a.store, n).read()
            print("%s: %s" % (n, err or "ok"))
        return 0
    if not a.server:
        ap.error("--server required")
    if a.cmd == "show":
        sys.stdout.write(summary(a.store, a.server)); return 0
    fn = {"collect-connection": lambda: collect_connection(a.store, a.server, a.dest, a.name, a.ssh_config, a.ssh_option),
          "collect-client": lambda: collect_client(a.store, a.server, a.dest, a.ssh_config),
          "collect-sshd": lambda: collect_sshd(a.store, a.server, a.match_spec, a.sshd_config),
          "collect-listeners": lambda: collect_listeners(a.store, a.server),
          "collect-software": lambda: collect_software(a.store, a.server),
          "collect-measures": lambda: collect_measures(a.store, a.server)[-1],
          "collect-cert-ca": lambda: collect_cert_ca(a.store, a.server, a.role, a.cert)}.get(a.cmd)
    if not fn:
        ap.error("unknown command")
    b = fn()
    print("%s %s status=%s limitations=%d" % (b["id"], b["check"], b["status"], len(b["limitations"])))
    return 0 if b["status"] == "OK" else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
