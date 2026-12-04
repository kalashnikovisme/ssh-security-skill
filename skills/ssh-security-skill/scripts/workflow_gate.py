#!/usr/bin/env python3
"""One enforcement point before any state-changing operation (stdlib only).

The class of an operation is NOT taken from the stage name. It is derived from the operation's EFFECTS (operations.py):
  * what the command would change is computed from its parsed arguments and, for configuration changes, from the candidate file
    versus the current file (new classical algorithms, new/wider listeners, weaker authentication, forwarding, lost compensating
    measures, firewall openings);
  * every violation the operation would create must be covered, individually, by a valid exception (exceptions.py);
  * an operation whose effects cannot be determined is never allowed because it is called "transitional".
The user-approved stage only decides which preconditions apply. It never lowers them.

Preconditions are backed by the ledger, not by fields an agent can write:
  user gates   consent.py grant gate (independent access, preserved session, rollback plan) bound to the CURRENT plan record
  automatic    `rollback.tested` evidence from rollback_guard.py verify (backup identical to the current target, validated, rehearsed)
  freshness    every evidence record is re-fingerprinted against the live files/binaries/listeners before it counts
Plan record: evidence.py plan-set. A new record voids all approvals, also when the hash goes back to an old value.

Operation classes: audit (read-only, always allowed) | transitional (security-improving, known effects, no uncovered violation)
                   operate (policy PASS/APPROVED_EXCEPTION) | vulnerable (creates violations: every one covered)

  workflow_gate.py check --store DIR [--state FILE] --server ALIAS [--today D] [--closing-last-access] -- COMMAND...
  workflow_gate.py post  --store DIR --server ALIAS            (are the postconditions of authorised operations satisfied?)
  exit: 0 allowed | 10 not allowed yet (missing approval/evidence) | 20 denied (forbidden / policy / unknown effects)
"""
import argparse
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence  # noqa: E402
import exceptions  # noqa: E402
import operations  # noqa: E402
import policy_engine as pe  # noqa: E402
import safety_gate  # noqa: E402

TRANSITIONAL = ("test", "upgrade", "verify", "rollback")
PLAN_MAX_AGE = 24 * 3600
USER_GATES = {"transitional": ("independent_access_verified", "existing_session_preserved", "rollback_plan_prepared"),
              "operate": ("independent_access_verified", "rollback_plan_prepared"),
              "vulnerable": ("independent_access_verified", "existing_session_preserved", "rollback_plan_prepared", "console_access_verified_by_user")}
CHANGING_OPS = ("config_apply", "service_reload", "package_update", "firewall_allow", "firewall_deny", "rollback_restore")
REQUIRES_TESTED_ROLLBACK = ("config_apply", "service_reload", "package_update", "firewall_allow", "service_stop")


def _gate_ok(tr, server, name, plan_id, day):
    return any(e["body"].get("kind") == "gate" and e["body"]["payload"].get("name") == name and e["body"]["payload"].get("server") == server
               and e["body"]["payload"].get("plan_record") == plan_id and e["body"].get("expires_on", "0") >= day for e in tr.consents)


def _verified(tr, server, check, fresh, here):
    """Newest record of `check` that is usable, made on the bound node, and still matches the live state of its inputs."""
    b = evidence.latest(tr.evid, check, server)
    if not b or not tr.node_bound(server, here) or b["scope"].get("node") != here:
        return None
    fn = fresh or evidence.current_inputs_hash
    return b if b.get("inputs_hash") and fn(b.get("inputs")) == b["inputs_hash"] else None


def post_ok(store, server, today=None, fresh=None):
    """Every authorised operation of the current plan has its postconditions: fresh evidence collected AFTER the authorisation."""
    tr = evidence.Trust(store, today)
    if not tr.ok:
        return False, ["ledger failed verification"]
    plan = tr.current_plan(server)
    if not plan:
        return False, ["no plan record"]
    missing = []
    here = evidence.node_id(store)
    for e in tr.evid:
        b = e["body"]
        if b.get("check") != "op.authorized" or b["scope"].get("server") != server or b["result"].get("plan_record") != plan["id"]:
            continue
        for chk in b["result"].get("post", []):
            r = _verified(tr, server, chk, fresh, here)
            if not r or r["executed_at"] <= b["executed_at"]:
                missing.append("%s after %s" % (chk, b["result"].get("op")))
    return (not missing), (["postconditions satisfied"] if not missing else sorted(set("re-collect %s" % m for m in missing)))


def consumed_ids(tr, server):
    return {e["body"]["result"].get("consent_id") for e in tr.evid if e["body"].get("check") == "op.executed" and e["body"]["scope"].get("server") == server}


def matching_operation(tr, command, server, plan):
    """Newest user approval for this exact command on the CURRENT plan record that has not been used up (single use)."""
    day = tr.today.isoformat()
    used = consumed_ids(tr, server)
    return next((e["body"] for e in reversed(tr.consents) if e["body"].get("kind") == "operation"
                 and e["body"]["id"] not in used
                 and e["body"]["payload"].get("server") == server and e["body"]["payload"].get("command") == command.strip()
                 and e["body"]["payload"].get("plan_record") == plan["id"] and e["body"]["payload"].get("plan_hash") == plan["result"].get("plan_hash")
                 and e["body"].get("expires_on", "0") >= day and pe.parse_day(e["body"]["granted_on"]) <= tr.today), None)


def check(command, store, state_path, server, today=None, closing_last_access=False, now_ts=None, fresh=None):
    """Return (code, class, reasons). code 0 allowed, 10 incomplete, 20 denied."""
    r = safety_gate.classify(command)
    if r.verdict == "forbidden":
        return 20, "forbidden", r.reasons
    if r.verdict == "read_only":
        return 0, "audit", ["read-only audit is always allowed (a FAIL infrastructure can still be audited)"]
    tr = evidence.Trust(store, today)
    if not tr.ok:
        return 20, "unknown", ["consent/evidence ledger failed verification: %s %s" % (tr.cerr or "", tr.eerr or "")]
    day = tr.today.isoformat()
    plan = tr.current_plan(server)
    if not plan:
        return 10, "unknown", ["no current plan record in the ledger: run an audit and `evidence.py plan-set` first"]
    if plan["expires_at"] < evidence.iso(evidence.now()):
        return 10, "unknown", ["plan record is older than 24h: record the plan again (approvals void)"]
    op = matching_operation(tr, command, server, plan)
    if not op:
        return 10, "unknown", ["no user-approved operation for this exact command, server and the CURRENT plan record "
                               "(approval is typed by the user: consent.py grant operation; an earlier approval does not survive a plan change)"]
    pl = op["payload"]
    stage = pl["stage"]
    cls = "transitional" if stage in TRANSITIONAL else stage
    here = evidence.node_id(store)
    # ---- effects of THIS command (not the stage name)
    eff = operations.analyze(command)
    files = operations.input_files(command)
    if files:
        now_h = evidence.current_inputs_hash({"files": files})
        if now_h is None or now_h != pl.get("input_files_hash"):
            return 10, cls, ["the files this command applies changed after the user approved it: approve the current content again"]
    instance = pl.get("instance")
    tgt = operations.target_of(command)
    if eff.op in ("config_apply", "rollback_restore") and not tgt:
        return 20, cls, ["the configuration target of this command is ambiguous or missing"]
    if tgt and instance != evidence.instance_id(tgt):
        return 20, cls, ["approval names instance %s but the command changes the configuration of %s" % (instance, evidence.instance_id(tgt))]
    # ---- user gates and tested rollback, backed by the ledger
    reasons = ["gate not confirmed by the user in the ledger for this plan: %s" % g for g in USER_GATES[cls] if not _gate_ok(tr, server, g, plan["id"], day)]
    if eff.op in REQUIRES_TESTED_ROLLBACK or cls == "vulnerable":
        rb = _verified(tr, server, "rollback.tested", fresh, here)
        if rb and tgt and rb["result"].get("target") != os.path.realpath(tgt):
            rb = None           # a rehearsal on some other file proves nothing about this target
        if not rb:
            reasons.append("rollback is not TESTED: no fresh `rollback.tested` evidence (rollback_guard.py verify); a rollback plan on paper is not a tested rollback")
    if reasons:
        return 10, cls, reasons
    if stage in ("upgrade",) and state_path and os.path.exists(state_path):
        import state_store
        ok, bl = state_store.Store(state_path).can_enter(server, "upgrade")
        if not ok:
            return 10, cls, ["workflow state does not allow the upgrade stage: %s" % "; ".join(bl[:4])]
    if eff.op == "service_stop":
        ok, why = post_ok(store, server, today, fresh)
        import state_store
        sok, sbl = (state_store.Store(state_path).can_disable_legacy(server) if state_path and os.path.exists(state_path) else (False, ["no workflow state"]))
        if not ok or not sok:
            return 10, cls, (why if not ok else []) + sbl[:4]
        return 0, cls, ["postconditions of earlier operations are satisfied and the legacy-disable conditions hold"]
    if eff.op == "service_reload":
        ev, _, _ = evidence.assemble(store, server, today, fresh=fresh)
        if not evidence.instances(tr.evid, server) or ev["evidence_notes"]["stale"] or not ev["evidence_notes"]["node_bound"]:
            return 10, cls, ["the on-disk configuration is not proven equal to the audited one (no fresh server.config evidence for this machine): re-audit before reloading"]
    # ---- violations
    if not eff.known:
        if cls == "operate":
            pass            # an ordinary operation (deploy/backup) is not a configuration change; policy status decides below
        else:
            return 20, cls, ["effects of this command cannot be determined (%s); it is not allowed as '%s'. Use a typed operation "
                             "(operations.py) or ask for an explicit, scoped exception" % ("; ".join(eff.notes), stage)]
    elif eff.violations:
        ok, why = exceptions.authorize(eff.violations, store, server, instance, pl.get("service"), today, fresh)
        if not ok:
            return 20, cls, ["the operation creates %d violation(s) that no valid exception covers: %s" % (len(eff.violations), "; ".join(why)[:400])]
    if cls == "vulnerable" and eff.known and not eff.violations:
        return 20, cls, ["stage 'vulnerable' but the operation creates no violation: use the stage that matches its real effect"]
    if cls == "vulnerable" and not eff.known:
        return 20, cls, ["a vulnerable operation must have determinable effects so each violation can be covered"]
    rec_post = lambda: evidence.record(store, server, "op.authorized", "workflow_gate.py", {}, {"plan_record": plan["id"], "op": eff.op or "unknown", "post": list(eff.post)},
                                       "OK", ttl=24 * 3600)
    if cls == "transitional" or (cls == "vulnerable"):
        rec_post()
        return 0, cls, ["typed operation '%s', effects known, %s; post-verify: %s" % (eff.op, "every violation covered" if eff.violations else "no violation created",
                                                                                      ",".join(eff.post) or "-")]
    # operate
    ev, trusted, tr2 = evidence.assemble(store, server, today, closing_last_access=bool(closing_last_access), fresh=fresh)
    res = pe.evaluate(ev, today, trusted=trusted, ledger=tr2)
    rec = evidence.record(store, server, "policy.run", "workflow_gate.py", {}, {"plan_hash": plan["result"].get("plan_hash"), "security_status": res["security_status"]}, "OK", ttl=300)
    sec = res["security_status"]
    if sec == pe.PASS:
        return 0, cls, ["policy PASS (run %s)" % rec["id"]]
    if sec == pe.EXC:
        return 0, cls, ["policy APPROVED_EXCEPTION (not PASS) for the exact scope (run %s)" % rec["id"]]
    bad = ["%s=%s" % (n, s) for n, _, _, s in res["matrix"] if s not in (pe.PASS, pe.NA)]
    return 20, cls, ["policy status %s blocks new operations (access is NOT cut): %s" % (sec, ", ".join(bad[:6]))]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd")
    ap.add_argument("--store", default=".ssh-security")
    ap.add_argument("--state", default=".ssh-security/state.json")
    ap.add_argument("--server", required=True)
    ap.add_argument("--today")
    ap.add_argument("--closing-last-access", action="store_true")
    tail = []
    if "--" in argv:
        k = argv.index("--")
        argv, tail = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    if a.cmd == "post":
        ok, why = post_ok(a.store, a.server, a.today)
        print("%s: %s" % ("POST_OK" if ok else "POST_PENDING", "; ".join(why)))
        return 0 if ok else 10
    if a.cmd != "check" or not tail:
        ap.error("usage: check ... -- COMMAND  |  post")
    cmd = " ".join(tail)
    code, cls, why = check(cmd, a.store, a.state, a.server, a.today, a.closing_last_access)
    print("%s [%s]: %s" % ({0: "ALLOWED", 10: "NOT_ALLOWED_YET", 20: "DENIED"}[code], cls, "; ".join(why)))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
