#!/usr/bin/env python3
"""Workflow state, approvals and hard gates (stdlib only).

Enforces in code what SKILL.md demands in prose:
  * audit is read-only; the approval to audit is NOT approval to change anything
  * an approval is scoped to ONE server alias + ONE stage + an exact command list
  * a material plan change voids all approvals
  * `upgrade` is blocked until tests passed, access fallback is confirmed,
    rollback is tested, the dependency map is confirmed and an upgrade approval exists
  * the legacy SSH service may only be disabled after the new one is verified
  * work can resume after an interruption (state is written atomically after every step)

State holds ONLY pseudonymous aliases, statuses and notes - never hostnames, IPs, keys
or raw command output. Keep the file out of Git (default path is git-ignored).

  state_store.py --state FILE <command> ...
    init | status SERVER | record SERVER CHECK STATUS [--note TEXT]
    confirm SERVER GATE | approve SERVER STAGE --plan-hash H -- CMD...
    authorize SERVER STAGE -- CMD | can-enter SERVER STAGE | can-disable-legacy SERVER
    set-plan SERVER HASH | resume SERVER
"""
import argparse
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safety_gate  # noqa: E402

STAGES = ["audit", "plan", "test", "upgrade", "verify", "rollback"]
STATUSES = ["PASS", "FAIL", "WARNING", "NOT TESTED", "NOT APPLICABLE", "BLOCKED"]
GATES = ["existing_session_preserved", "independent_access_verified", "console_access_verified_by_user",
         "rollback_plan_prepared", "rollback_tested", "dependency_map_confirmed_by_user", "backups_verified",
         "connectors_inventory_confirmed_by_user"]
REQUIRED_TESTS = ["existing_method_connect", "new_method_connect", "server_auth", "kex_negotiated",
                  "remote_command_exit_codes", "scp_sftp", "integrations", "negative_algorithms",
                  "negative_auth", "no_fallback", "backup_restore"]
PRE_UPGRADE = ["audit_complete", "plan_complete"]


def now():
    return int(time.time())


class Store:
    def __init__(self, path):
        self.path = path
        self.data = {"version": 1, "servers": {}}
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)

    def save(self):
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def server(self, alias):
        return self.data["servers"].setdefault(alias, {"checks": {}, "gates": {}, "approvals": [], "plan_hash": None, "log": []})

    def log(self, alias, msg):
        self.server(alias)["log"].append({"t": now(), "msg": msg})

    # --- recording -------------------------------------------------------
    def record(self, alias, check, status, note=""):
        if status not in STATUSES:
            raise ValueError("status must be one of %s" % STATUSES)
        s = self.server(alias)
        if status == "NOT APPLICABLE" and not note:
            raise ValueError("NOT APPLICABLE requires a note explaining why")
        s["checks"][check] = {"status": status, "note": note, "t": now()}
        self.log(alias, "record %s=%s" % (check, status))
        self.save()

    def confirm(self, alias, gate):
        if gate not in GATES:
            raise ValueError("unknown gate; one of %s" % GATES)
        self.server(alias)["gates"][gate] = now()
        self.log(alias, "gate confirmed: %s" % gate)
        self.save()

    def set_plan(self, alias, plan_hash):
        s = self.server(alias)
        if s["plan_hash"] and s["plan_hash"] != plan_hash:
            s["approvals"] = []          # material change -> approvals void
            self.log(alias, "plan changed: all approvals voided")
        s["plan_hash"] = plan_hash
        s["plan_t"] = now()
        self.save()

    # --- approvals -------------------------------------------------------
    def approve(self, alias, stage, commands, plan_hash=None):
        """Call ONLY after the user has explicitly approved exactly these commands for this server and stage."""
        if stage not in STAGES:
            raise ValueError("unknown stage")
        s = self.server(alias)
        for c in commands:
            if safety_gate.classify(c).verdict == "forbidden":
                raise PermissionError("forbidden command cannot be approved: %s" % c)
        s["approvals"].append({"stage": stage, "commands": [c.strip() for c in commands],
                               "plan_hash": plan_hash or s["plan_hash"], "t": now()})
        self.log(alias, "approval granted for stage %s (%d command(s))" % (stage, len(commands)))
        self.save()

    def authorize(self, alias, stage, command):
        """(allowed?, reason). Read-only commands are allowed in every stage; anything else needs a matching approval."""
        r = safety_gate.classify(command)
        if r.verdict == "forbidden":
            return False, "forbidden: " + "; ".join(r.reasons)
        if r.verdict == "read_only":
            return True, "read-only"
        if stage == "audit":
            return False, "audit stage is read-only; a state-changing command needs a separate approval in a later stage"
        s = self.server(alias)
        for a in s["approvals"]:
            if a["stage"] == stage and command.strip() in a["commands"] and a.get("plan_hash") == s["plan_hash"]:
                return True, "approved for this server and stage"
        return False, "no explicit approval for this exact command on this server in stage '%s'" % stage

    # --- gates -----------------------------------------------------------
    def _check_ok(self, s, name):
        c = s["checks"].get(name)
        return bool(c) and c["status"] in ("PASS", "NOT APPLICABLE")

    def can_enter(self, alias, stage):
        s = self.server(alias)
        blockers = []
        if stage in ("audit", "rollback"):
            return True, []
        if stage in ("plan", "test", "upgrade", "verify") and not self._check_ok(s, "audit_complete"):
            blockers.append("audit not complete")
        if stage in ("test", "upgrade", "verify") and not self._check_ok(s, "plan_complete"):
            blockers.append("plan not complete")
        if stage == "test" and not any(a["stage"] == "test" for a in s["approvals"]):
            blockers.append("no approval for the test stage (parallel service / staging) from the user")
        if stage == "upgrade":
            for t in REQUIRED_TESTS:
                c = s["checks"].get(t)
                if c is None or c["status"] in ("NOT TESTED", "BLOCKED"):
                    blockers.append("required test not run or blocked: %s" % t)
                elif c["status"] == "FAIL":
                    blockers.append("required test FAILED: %s" % t)
            for g in GATES:
                if g not in s["gates"]:
                    blockers.append("gate not confirmed: %s" % g)
            if not any(a["stage"] == "upgrade" and a.get("plan_hash") == s["plan_hash"] for a in s["approvals"]):
                blockers.append("no explicit user approval for the upgrade stage on the current plan")
        if stage == "verify" and not any(a["stage"] == "upgrade" for a in s["approvals"]):
            blockers.append("nothing was upgraded under an approval")
        return (not blockers), blockers

    def can_disable_legacy(self, alias):
        s = self.server(alias)
        blockers = []
        for c in ("new_service_verified", "negative_auth", "no_fallback", "integrations", "backup_restore"):
            if not self._check_ok(s, c):
                blockers.append("%s is not PASS" % c)
        for g in ("independent_access_verified", "console_access_verified_by_user", "rollback_tested", "connectors_inventory_confirmed_by_user"):
            if g not in s["gates"]:
                blockers.append("gate not confirmed: %s" % g)
        conns = {k: v for k, v in s["checks"].items() if k.startswith("connector:")}
        if not conns:
            blockers.append("no connector recorded (record every user/service that connects, e.g. connector:github-deploy)")
        for k, v in conns.items():
            if v["status"] not in ("PASS", "NOT APPLICABLE"):
                blockers.append("%s is %s: the user has not confirmed it connects with the new crypto" % (k, v["status"]))
        return (not blockers), blockers

    def resume(self, alias):
        s = self.server(alias)
        done = sorted(k for k, v in s["checks"].items() if v["status"] in ("PASS", "NOT APPLICABLE"))
        todo = [t for t in REQUIRED_TESTS if t not in done]
        stage = "audit"
        for st in ["plan", "test", "upgrade", "verify"]:
            if self.can_enter(alias, st)[0]:
                stage = st
        return {"furthest_enterable_stage": stage, "completed": done, "outstanding_tests": todo,
                "gates_missing": [g for g in GATES if g not in s["gates"]],
                "last_log": s["log"][-5:]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", default=".ssh-security/state.json")
    ap.add_argument("cmd")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--note", default="")
    ap.add_argument("--plan-hash")
    ns, rest = ap.parse_known_args()
    if "--" in sys.argv:
        k = sys.argv.index("--")
        ns.args = [a for a in ns.args if a not in sys.argv[k + 1:]]
        cmd_tail = sys.argv[k + 1:]
    else:
        cmd_tail = []
    st = Store(ns.state)
    a = ns.args
    if ns.cmd == "init":
        st.save(); print("initialized"); return
    if ns.cmd == "record":
        st.record(a[0], a[1], a[2], ns.note); print("ok"); return
    if ns.cmd == "confirm":
        st.confirm(a[0], a[1]); print("ok"); return
    if ns.cmd == "set-plan":
        st.set_plan(a[0], a[1]); print("ok"); return
    if ns.cmd == "approve":
        st.approve(a[0], a[1], cmd_tail, ns.plan_hash); print("ok"); return
    if ns.cmd == "authorize":
        ok, why = st.authorize(a[0], a[1], " ".join(cmd_tail)); print(("ALLOWED: " if ok else "DENIED: ") + why); sys.exit(0 if ok else 1)
    if ns.cmd == "can-enter":
        ok, bl = st.can_enter(a[0], a[1]); print("OK" if ok else "BLOCKED:\n- " + "\n- ".join(bl)); sys.exit(0 if ok else 1)
    if ns.cmd in ("can-disable-legacy", "can-replace-old"):
        ok, bl = st.can_disable_legacy(a[0]); print("OK" if ok else "BLOCKED:\n- " + "\n- ".join(bl)); sys.exit(0 if ok else 1)
    if ns.cmd in ("resume", "status"):
        print(json.dumps(st.resume(a[0]), indent=2)); return
    sys.exit("unknown command")


if __name__ == "__main__":
    main()
