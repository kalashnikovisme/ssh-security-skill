#!/usr/bin/env python3
"""Per-violation exception coverage (stdlib only).

An operation may create SEVERAL violations (operations.py). Each one must be covered, individually, by a valid exception:
a consent the USER typed (consent.py), unchanged since approval, unexpired, and bound to ALL of:
  server, environment, service, sshd instance, plan record (the plan epoch), and a `grants` entry that matches the violation's
  kind and its specific fields (purpose + algorithm, principal/Match scope, interface + port, setting + value).
Exposure is checked against the LIVE listener table, not against what was written when the exception was created, and the exception
is void while ANY required compensating measure is not holding now.

A general "an exception exists" is never enough; a wildcard in a grant is never accepted.
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence  # noqa: E402
import policy_engine as pe  # noqa: E402

RANK = {"loopback": 0, "internal": 1, "public": 2}
KEYS = {"enable_algorithm": ("purpose", "algorithm"), "open_listener": ("interface", "port"),
        "weaken_auth": ("setting", "value"), "enable_forwarding": ("setting", "value"),
        "disable_compensating": ("setting",), "open_firewall": ("setting",)}


def live_exposure(tr, server, instance):
    """Highest exposure among the SSH listeners that belong to `instance`, from the newest listener inventory.
    Unknown -> 'public' (the conservative answer)."""
    ls = evidence.latest(tr.evid, "paths.listening", server)
    inst = next((i for i in evidence.instances(tr.evid, server) if i["scope"].get("instance") == instance), None)
    if not ls or not inst:
        return "public"
    ports = set(inst["result"].get("ports", []))
    ex = [RANK[l["exposure"]] for l in ls["result"]["listeners"] if l.get("is_ssh") and str(l["port"]) in ports]
    return {v: k for k, v in RANK.items()}[max(ex)] if ex else "public"


def grant_matches(g, v):
    if not isinstance(g, dict) or g.get("kind") != v["kind"]:
        return False
    for k in KEYS.get(v["kind"], ()):
        if v.get(k) is None or g.get(k) != v.get(k):          # exact match only; a missing/None/'*' field never matches
            return False
    return (g.get("principal") or None) == (v.get("principal") or None)


def authorize(violations, store, server, instance, service, today=None, fresh=None):
    """(ok, reasons). ok only if EVERY violation is covered by a valid, currently effective exception."""
    if not violations:
        return True, ["no violation is created by this operation"]
    ev, trusted, tr = evidence.assemble(store, server, today, fresh=fresh)
    if not trusted:
        return False, ["ledger failed verification: %s %s" % (tr.cerr or "", tr.eerr or "")]
    plan = tr.current_plan(server)
    if not plan:
        return False, ["no plan record in the evidence ledger"]
    env = ev.get("environment")
    if not env:
        return False, ["environment of this server is not attested by the user"]
    db = pe.load_db()
    live = live_exposure(tr, server, instance)
    reasons = []
    valid = []
    for exc in ev["exceptions"]:
        sc = exc.get("scope") or {}
        st, why = pe.validate_exception(exc, exc.get("algorithm"), server, env, sc.get("connection"), tr.today.isoformat(), db, tr)
        if st != pe.EXC:
            reasons.append("exception %s not effective: %s" % (exc.get("consent_id"), "; ".join(why)[:160]))
            continue
        if exc.get("service") != service or exc.get("instance") != instance:
            reasons.append("exception %s is for another service/instance" % exc.get("consent_id"))
            continue
        if exc.get("plan_record") != plan["id"]:
            reasons.append("exception %s belongs to an older plan version" % exc.get("consent_id"))
            continue
        if RANK.get(live, 2) > RANK.get(exc.get("exposure"), -1):
            reasons.append("exception %s allows exposure %s but the live listeners are %s" % (exc.get("consent_id"), exc.get("exposure"), live))
            continue
        if live == "public" and not tr.public_consent_ok(exc.get("public_exposure_consent_id"), exc, tr.today):
            reasons.append("live exposure is public and there is no separate public-exposure consent")
            continue
        valid.append(exc)
    for v in violations:
        vx = dict(v)
        if vx["kind"] == "open_listener" and RANK.get(vx.get("exposure"), 2) > RANK.get(live, 2):
            live_v = vx["exposure"]
        else:
            live_v = live
        hit = next((e for e in valid if any(grant_matches(g, vx) for g in e.get("grants") or [])
                    and RANK[live_v] <= RANK.get(e.get("exposure"), -1)), None)
        if not hit:
            reasons.append("NOT COVERED: %s" % ", ".join("%s=%s" % (k, vx[k]) for k in sorted(vx) if vx[k] is not None))
    return (not [r for r in reasons if r.startswith("NOT COVERED")]), reasons or ["every violation is covered by a valid exception"]
