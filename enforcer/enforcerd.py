#!/usr/bin/env python3
"""ssh-security isolated enforcer (ISOLATED_ENFORCEMENT mode). Python 3 standard library only.

Trust boundary
  agent    OS user that runs the AI agent. Can only talk to AGENT_SOCKET with a small typed API. No access to the store, the
           integrity key, the TOTP secret, this program, the skill copy or the policy.
  human    OS user (or any user the owner lists) that holds the TOTP secret on an authenticator. Talks to APPROVE_SOCKET only.
  enforcer dedicated unprivileged OS user running THIS daemon. Owns the store (ledgers + integrity key + anchors), runs the
           evidence collectors, the policy engine and the restricted executor.

Five roles, five code paths here:
  proposer   agent.propose / agent.plan_set             (the agent only SUGGESTS)
  collector  agent.collect                               (collectors run HERE, as the enforcer, on THIS machine)
  policy     workflow_gate.check / exceptions            (evaluated by the enforcer on its own evidence)
  consent    approve.* (human socket, TOTP)              (the agent has no path to it; the approval content comes from the stored request)
  executor   agent.execute                               (typed operations only; re-checked immediately before running)

There is no "run this command" API. The daemon never accepts a command line that was not first proposed, analysed by
operations.py, approved by the human for exactly that text and plan, and re-checked at execution time.
Peer identity comes from SO_PEERCRED (kernel-provided), never from the request.
"""
import contextlib
import hashlib
import hmac
import io
import json
import os
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time

CONF = os.environ.get("SSH_SECURITY_ENFORCER_CONF", "/etc/ssh-security/enforcer.json")


def load_conf(path=CONF):
    with open(path) as f:
        c = json.load(f)
    for k in ("store", "skill_scripts", "agent_socket", "approve_socket", "agent_uids", "human_uids", "totp_secret_file", "allowed_dirs"):
        if k not in c:
            raise SystemExit("config missing %s" % k)
    return c


# ------------------------------------------------------------------ TOTP (RFC 6238, SHA-1, 6 digits, 30 s)
def totp(secret, t=None, step=30):
    c = int((t or time.time()) // step)
    h = hmac.new(secret, struct.pack(">Q", c), "sha1").digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000), c


class Approver:
    """Single-use TOTP with a lockout: five wrong codes in five minutes close the approval path for five minutes."""

    def __init__(self, secret, skew=1):
        self.secret, self.used, self.fails, self.lock_until, self.skew = secret, set(), [], 0, skew
        self.mu = threading.Lock()

    def check(self, code, now=None):
        now = now or time.time()
        with self.mu:
            if now < self.lock_until:
                return False
            self.fails = [t for t in self.fails if now - t < 300]
            for off in range(-self.skew, self.skew + 1):
                good, ctr = totp(self.secret, now + 30 * off)
                if hmac.compare_digest(str(code), good) and ctr not in self.used:
                    self.used.add(ctr)
                    return True
            self.fails.append(now)
            if len(self.fails) >= 5:
                self.lock_until = now + 300
            return False


# ------------------------------------------------------------------ daemon
class Enforcer:
    def __init__(self, conf):
        self.c = conf
        sys.path.insert(0, conf["skill_scripts"])
        global evidence, consent, workflow_gate, operations, policy_engine
        import evidence, consent, workflow_gate, operations, policy_engine  # noqa: E401
        self.evidence, self.consent, self.gate, self.ops = evidence, consent, workflow_gate, operations
        with open(conf["totp_secret_file"], "rb") as f:
            import base64
            raw = f.read().strip()
            try:
                raw = base64.b32decode(raw + b"=" * (-len(raw) % 8))      # the installer stores the base32 form shown to the user
            except ValueError:
                pass
            self.approver = Approver(raw, int(conf.get("totp_skew_steps", 1)))
        self.store = conf["store"]
        os.environ.setdefault("SSH_SECURITY_ANCHOR_DIR", os.path.join(os.path.dirname(self.store.rstrip("/")), "anchors"))
        self.pending = {}
        self.mu = threading.Lock()
        self.today = None                               # tests may pin the date

    # -- helpers
    def allowed_path(self, p):
        rp = os.path.realpath(p or "")
        return any(rp == d or rp.startswith(d.rstrip("/") + "/") for d in map(os.path.realpath, self.c["allowed_dirs"])) and os.path.exists(rp)

    def day(self):
        return self.today or time.strftime("%Y-%m-%d", time.gmtime())

    # -- agent API
    def agent(self, req):
        op = req.get("op")
        server = req.get("server")
        if op == "status":
            ents, err = self.evidence.Ledger(self.store, "evidence").read()
            cons, cerr = self.evidence.Ledger(self.store, "consents").read()
            return {"ok": True, "mode": "ISOLATED_ENFORCEMENT", "evidence_ledger": err or "ok", "consent_ledger": cerr or "ok",
                    "node": self.evidence.node_id(self.store)}
        if op == "plan_set":
            if not server or not isinstance(req.get("hash"), str) or len(req["hash"]) < 16:
                return {"ok": False, "error": "need server and hash"}
            r = self.evidence.record(self.store, server, "plan.set", "enforcer", {}, {"plan_hash": req["hash"]}, "OK", ttl=24 * 3600)
            return {"ok": True, "plan_record": r["id"]}
        if op == "collect":
            return self.collect(server, req)
        if op == "propose":
            return self.propose(server, req)
        if op == "gate":
            return self.run_gate(req.get("request_id"), execute=False)
        if op == "execute":
            return self.run_gate(req.get("request_id"), execute=True)
        if op == "show":
            buf = self.evidence.summary(self.store, server or "")
            return {"ok": True, "summary": buf}
        return {"ok": False, "error": "forbidden or unknown operation for the agent: %r" % op}

    def collect(self, server, req):
        what, ev = req.get("what"), self.evidence
        try:
            if what == "listeners":
                b = ev.collect_listeners(self.store, server)
            elif what == "software":
                b = ev.collect_software(self.store, server)
            elif what == "sshd":
                cfg = req.get("sshd_config")
                if cfg and not self.allowed_path(cfg):
                    return {"ok": False, "error": "sshd_config outside the allowed directories"}
                b = ev.collect_sshd(self.store, server, sshd_config=cfg)
            elif what == "client":
                if req.get("ssh_config") and (not self.allowed_path(req["ssh_config"]) or self.evidence.unsafe_ssh_config(req["ssh_config"])):
                    return {"ok": False, "error": "ssh_config outside the allowed directories or containing command-running directives"}
                b = ev.collect_client(self.store, server, req.get("dest"), req.get("ssh_config"))
            elif what == "rollback":
                tgt, bdir = req.get("target"), req.get("backup_dir")
                if not (tgt and bdir and self.allowed_path(tgt) and self.allowed_path(os.path.dirname(os.path.realpath(bdir)))):
                    return {"ok": False, "error": "target/backup_dir outside the allowed directories"}
                rg = os.path.join(self.c["skill_scripts"], "rollback_guard.py")
                vc = {"sshd_t": "sshd -t -f {file}"}.get(req.get("validate"), "true {file}")        # fixed choices: never a caller-supplied command
                for mode, extra in (("prepare", ["--execute"]), ("verify", ["--store", self.store, "--server", server, "--validate-cmd", vc])):
                    p = subprocess.run([sys.executable, rg, mode, "--target", tgt, "--backup-dir", bdir] + extra, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
                return {"ok": p.returncode == 0, "result": p.stdout.strip()[-200:]}
            elif what == "measures":
                b = ev.collect_measures(self.store, server)[-1]
            else:
                return {"ok": False, "error": "unknown collector"}
        except (OSError, ValueError, RuntimeError) as ex:
            return {"ok": False, "error": ex.__class__.__name__}
        return {"ok": True, "record": b["id"], "check": b["check"], "status": b["status"], "limitations": len(b["limitations"])}

    def propose(self, server, req):
        cmd, stage = (req.get("command") or "").strip(), req.get("stage")
        if not (server and cmd and stage in ("test", "upgrade", "verify", "rollback", "operate", "vulnerable")):
            return {"ok": False, "error": "need server, stage and command"}
        tr = self.evidence.Trust(self.store, self.day())
        plan = tr.current_plan(server)
        if not plan:
            return {"ok": False, "error": "no plan record: plan_set first"}
        eff = self.ops.analyze(cmd)
        files = self.ops.input_files(cmd)
        if self.ops.target_of(cmd) is None and self.ops.analyze(cmd).op in ("config_apply", "rollback_restore"):
            return {"ok": False, "error": "ambiguous target"}
        for f in files:
            if not self.allowed_path(f):
                return {"ok": False, "error": "file outside the allowed directories: refused"}
        tgt = self.ops.target_of(cmd)
        if tgt:
            if not self.allowed_path(tgt):
                return {"ok": False, "error": "target outside the allowed directories: refused"}
            req["instance"] = self.evidence.instance_id(tgt)       # derived here: the agent cannot name another instance
        else:
            req["instance"] = None
        rid = hashlib.sha256(("%s|%s|%s|%s" % (server, cmd, plan["id"], time.time())).encode()).hexdigest()[:12]
        rec = {"server": server, "stage": stage, "command": cmd, "service": req.get("service"), "instance": req.get("instance"),
               "plan_record": plan["id"], "plan_hash": plan["result"]["plan_hash"], "effects_known": eff.known,
               "violations": eff.violations, "op": eff.op, "input_files_hash": self.evidence.current_inputs_hash({"files": files}) if files else None, "files": files}
        rec["t"] = time.time()
        with self.mu:
            self.pending = {k: v for k, v in self.pending.items() if time.time() - v["t"] < 3600}
            if len(self.pending) >= 50:
                return {"ok": False, "error": "too many pending requests"}
            self.pending[rid] = rec
        return {"ok": True, "request_id": rid, "effects_known": eff.known, "operation": eff.op, "violations": eff.violations, "notes": eff.notes,
                "awaiting": "human approval on the approve socket (the agent cannot give it)"}

    def run_gate(self, rid, execute):
        r = self.pending.get(rid)
        if not r:
            return {"ok": False, "error": "unknown request"}
        code, cls, why = self.gate.check(r["command"], self.store, None, r["server"], self.day())
        out = {"ok": True, "decision": {0: "ALLOWED", 10: "NOT_ALLOWED_YET", 20: "DENIED"}[code], "class": cls, "reasons": why}
        if not execute:
            return out
        eff = self.ops.analyze(r["command"])
        if code != 0 or not eff.known or cls == "audit":
            out["executed"] = False
            return out
        # TOCTOU: the gate has just run on the live state; execute immediately, without a shell, with a hard timeout.
        argv = shlex.split(r["command"])
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            out.update({"executed": True, "exit_code": p.returncode, "output_tail": (p.stdout + p.stderr)[-400:]})
        except (OSError, subprocess.TimeoutExpired) as ex:
            out.update({"executed": False, "error": ex.__class__.__name__})
        tr = self.evidence.Trust(self.store, self.day())
        opc = self.gate.matching_operation(tr, r["command"], r["server"], tr.current_plan(r["server"]))
        self.evidence.record(self.store, r["server"], "op.executed", "enforcer", {}, {"plan_record": r["plan_record"], "op": eff.op, "exit": out.get("exit_code"),
                                                                                       "consent_id": opc["id"] if opc else None}, "OK", ttl=24 * 3600)
        self.pending.pop(rid, None)
        return out

    # -- human API (TOTP-gated)
    def approve(self, req):
        op = req.get("op")
        if op == "pending":
            return {"ok": True, "pending": {k: {x: v[x] for x in ("server", "stage", "command", "op", "effects_known", "violations", "service", "instance")} for k, v in self.pending.items()}}
        code = str(req.get("code", ""))
        confirm = lambda msg: self.approver.check(code)
        ns = type("A", (), {})()
        for k in ("store", "file", "server", "name", "value", "measure", "stage", "plan_hash", "command", "service", "instance"):
            setattr(ns, k, None)
        ns.store, ns.days, ns.public_exposure = self.store, int(req.get("days", 1)), False
        buf, err = io.StringIO(), io.StringIO()
        try:
            if op == "approve_operation":
                r = self.pending.get(req.get("request_id"))
                if not r:
                    return {"ok": False, "error": "unknown request"}
                ns.what, ns.server, ns.stage, ns.plan_hash, ns.command = "operation", r["server"], r["stage"], r["plan_hash"], r["command"]
                ns.service, ns.instance = r["service"], r["instance"]
                ns.expected_files_hash = r["input_files_hash"]          # approval binds the content the human reviewed at propose time
            elif op in ("grant_gate", "bind_node"):
                ns.what, ns.server, ns.name = ("gate" if op == "grant_gate" else "bind-node"), req.get("server"), req.get("name")
            elif op == "attest":
                ns.what, ns.server, ns.name, ns.value = "attest", req.get("server"), req.get("name"), req.get("value")
            elif op in ("grant_exception", "grant_decline", "grant_public"):
                import tempfile
                fd, fn = tempfile.mkstemp(prefix="exc-", suffix=".json", dir=self.store)
                with os.fdopen(fd, "w") as f:
                    json.dump(req.get("exception"), f)
                ns.what, ns.file, ns.measure = {"grant_exception": "exception", "grant_decline": "decline", "grant_public": "public"}[op], fn, req.get("measure")
                ns.public_exposure = bool(req.get("public_exposure"))
            else:
                return {"ok": False, "error": "unknown approval operation"}
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                    rc = self.consent.grant(ns, confirm=confirm)
            finally:
                if ns.file and os.path.exists(ns.file):
                    os.unlink(ns.file)
        except SystemExit as ex:
            return {"ok": False, "error": str(ex)[:200]}
        return {"ok": rc == 0, "result": buf.getvalue().strip(), "error": None if rc == 0 else "approval code rejected (wrong, reused or locked out)"}


def peer(conn):
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


def serve(sock_path, handler, allowed_uids, mode):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    s = socket.socket(socket.AF_UNIX)
    s.bind(sock_path)
    os.chmod(sock_path, mode)        # the DIRECTORY holding the socket (group-restricted by the installer) is the access boundary; the uid allowlist is the second layer
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn, handler, allowed_uids), daemon=True).start()


def handle(conn, handler, allowed_uids):
    with conn:
        try:
            uid = peer(conn)                                     # kernel-reported identity; allowed list is root-owned config
            if uid not in allowed_uids:
                conn.sendall(b'{"ok": false, "error": "peer uid not allowed"}\n')
                return
            conn.settimeout(10)
            data = b""
            while not data.endswith(b"\n") and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            resp = handler(json.loads(data.decode()))
        except (ValueError, OSError) as ex:
            resp = {"ok": False, "error": "bad request: %s" % ex.__class__.__name__}
        try:
            conn.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            pass


def main():
    conf = load_conf()
    e = Enforcer(conf)
    os.umask(0o077)
    t1 = threading.Thread(target=serve, args=(conf["agent_socket"], e.agent, set(conf["agent_uids"]), 0o666), daemon=True)
    t2 = threading.Thread(target=serve, args=(conf["approve_socket"], e.approve, set(conf["human_uids"]), 0o666), daemon=True)
    t1.start(); t2.start()
    t1.join()


if __name__ == "__main__":
    main()
