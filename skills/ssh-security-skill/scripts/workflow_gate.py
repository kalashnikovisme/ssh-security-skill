#!/usr/bin/env python3
"""One enforcement point before any state-changing operation (stdlib only).

Combines: command classification (safety_gate), the approved operation (consent ledger, typed by the user on a TTY),
plan freshness and identity (state_store), required gates (rollback, independent access), the quantum-strict policy
(policy_engine on evidence assembled from the verified store) and exceptions. The policy is evaluated HERE, at the moment of
the operation: it cannot be "forgotten", and a stale or edited plan voids the approval.

Operation classes (derived from the stage the USER approved, never chosen by the agent):
  audit        read-only commands on the safety_gate allowlist. Always allowed, even when the infrastructure FAILs policy.
  transitional stages test/upgrade/verify/rollback: security-improving work. Needs approval + plan + rollback + independent
               access. The SOURCE infrastructure may be FAIL; the gate does not require PASS but forbids creating new
               classical paths (those are class `vulnerable`).
  operate      ordinary operation (deploy, backup). Needs approval AND policy PASS (or APPROVED_EXCEPTION for that exact
               scope) AND verified recovery.
  vulnerable   creates/extends a vulnerable access path. Needs approval AND a valid exception consent for it; public
               availability needs a separate public-exposure consent.

An expired exception blocks new `operate`/`vulnerable` operations but never closes access and never blocks audit/transitional.

  workflow_gate.py check --store DIR --state FILE --server ALIAS [--today D] [--closing-last-access] -- COMMAND...
  exit: 0 allowed | 10 not allowed yet (missing approval/evidence) | 20 denied (forbidden / policy)
"""
import argparse
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence  # noqa: E402
import policy_engine as pe  # noqa: E402
import safety_gate  # noqa: E402

TRANSITIONAL = ("test", "upgrade", "verify", "rollback")
PLAN_MAX_AGE = 24 * 3600
REQUIRED_GATES = {"transitional": ("rollback_plan_prepared", "independent_access_verified"),
                  "operate": ("rollback_plan_prepared", "independent_access_verified"),
                  "vulnerable": ("rollback_plan_prepared", "independent_access_verified", "console_access_verified_by_user")}


def check(command, store, state_path, server, today=None, closing_last_access=False, now_ts=None):
    """Return (code, class, reasons). code 0 allowed, 10 incomplete, 20 denied."""
    r = safety_gate.classify(command)
    if r.verdict == "forbidden":
        return 20, "forbidden", r.reasons
    if r.verdict == "read_only":
        return 0, "audit", ["read-only audit is always allowed (a FAIL infrastructure can still be audited)"]
    reasons = []
    try:
        with open(state_path) as f:
            st = json.load(f)["servers"][server]
    except (OSError, ValueError, KeyError):
        return 10, "unknown", ["no workflow state for this server: run an audit and plan first (state_store.py)"]
    now_ts = now_ts or int(datetime.datetime.now().timestamp())
    plan, plan_t = st.get("plan_hash"), st.get("plan_t")
    if not plan or not plan_t:
        return 10, "unknown", ["no current plan recorded"]
    if now_ts - plan_t > PLAN_MAX_AGE:
        return 10, "unknown", ["plan is older than 24h: re-confirm the plan (approvals void)"]
    tr = evidence.Trust(store, today)
    if not tr.ok:
        return 20, "unknown", ["consent/evidence ledger failed verification: %s %s" % (tr.cerr or "", tr.eerr or "")]
    day = tr.today.isoformat()
    op = next((e["body"] for e in tr.consents if e["body"].get("kind") == "operation"
               and e["body"]["payload"].get("server") == server and e["body"]["payload"].get("command") == command.strip()
               and e["body"]["payload"].get("plan_hash") == plan and e["body"].get("expires_on", "0") >= day), None)
    if not op:
        return 10, "unknown", ["no user-approved operation for this exact command, server and CURRENT plan (approval is typed by the user: consent.py grant operation)"]
    stage = op["payload"]["stage"]
    cls = "transitional" if stage in TRANSITIONAL else stage
    for g in REQUIRED_GATES[cls]:
        if g not in st.get("gates", {}):
            reasons.append("gate not confirmed: %s" % g)
    if reasons:
        return 10, cls, reasons
    if cls == "transitional":
        return 0, cls, ["approved transitional operation; source status is not required to PASS"]
    ev, trusted, tr = evidence.assemble(store, server, today, closing_last_access=bool(closing_last_access))
    res = pe.evaluate(ev, today, trusted=trusted, ledger=tr)
    rec = evidence.record(store, server, "policy.run", "workflow_gate.py", {"plan_hash": plan}, {"security_status": res["security_status"]}, "OK",
                          ttl=300, transport=None)
    sec = res["security_status"]
    if cls == "operate":
        if sec == pe.PASS:
            return 0, cls, ["policy PASS (run %s)" % rec["id"]]
        if sec == pe.EXC:
            return 0, cls, ["policy APPROVED_EXCEPTION (not PASS) for the exact scope (run %s)" % rec["id"]]
        bad = ["%s=%s" % (n, s) for n, _, _, s in res["matrix"] if s not in (pe.PASS, pe.NA)]
        return 20, cls, ["policy status %s blocks new operations (access is NOT cut): %s" % (sec, ", ".join(bad[:6]))]
    # vulnerable
    exc_row = next(s for n, _, _, s in res["matrix"] if n == "Approved Exceptions")
    if exc_row != pe.EXC:
        return 20, cls, ["creating/extending vulnerable access needs a valid exception consent (row status %s)" % exc_row]
    return 0, cls, ["exception consent verified; public availability needs its own consent and is checked by the Network Bypass row"]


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
    if a.cmd != "check" or not tail:
        ap.error("usage: check ... -- COMMAND")
    cmd = " ".join(tail)
    code, cls, why = check(cmd, a.store, a.state, a.server, a.today, a.closing_last_access)
    print("%s [%s]: %s" % ({0: "ALLOWED", 10: "NOT_ALLOWED_YET", 20: "DENIED"}[code], cls, "; ".join(why)))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
