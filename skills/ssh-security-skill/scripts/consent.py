#!/usr/bin/env python3
"""User consent registry: the ONLY way an exception, a declined safeguard or a user attestation enters the ledger (stdlib only).

A consent is not a field in JSON. `grant` prints the exact scope on the controlling terminal (/dev/tty) and requires the
human to type a one-time code that is shown ONLY there. Without a controlling terminal (a plain agent shell, CI, a pipe)
it refuses. Entries go into the HMAC-chained ledger of scripts/evidence.py and are bound to a digest of the exact exception:
changing any scoped field voids the consent.

  consent.py grant exception  --store DIR --file EXC.json [--public-exposure]
  consent.py grant decline    --store DIR --file EXC.json --measure NAME      (one confirmation PER declined measure)
  consent.py grant public     --store DIR --file EXC.json                      (separate approval for public availability)
  consent.py grant attest     --store DIR --server ALIAS --name NAME [--value V] [--days N]
  consent.py grant measure    --store DIR --server ALIAS --measure NAME [--days N]
  consent.py grant bind-node  --store DIR --server ALIAS      (this alias IS this machine; evidence from here counts for no other alias)
  consent.py grant gate       --store DIR --server ALIAS --name GATE   (independent_access_verified, existing_session_preserved, ... bound to the CURRENT plan)
  consent.py grant operation  --store DIR --server ALIAS --stage S --plan-hash H --command CMD [--service SVC --instance I] [--days 1]
                              S: test upgrade verify rollback (transitional) | operate (ordinary operation) | vulnerable (creates/extends vulnerable access)
  consent.py list             --store DIR

Attestation names: recovery_verified firewall_ipv4_verified firewall_ipv6_verified other_paths_confirmed environment
                   no_classical_fallback:deployment no_classical_fallback:backup
These are USER-CONFIRMED facts. Reports must label them so; the agent may not present them as technically verified.
TRUST BOUNDARY: a hostile process with a pty could still drive this script as the same user; see docs/ENFORCEMENT.md.
"""
import argparse
import datetime
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence  # noqa: E402
import operations  # noqa: E402
import policy_engine as pe  # noqa: E402

GATE_NAMES = {"independent_access_verified", "existing_session_preserved", "console_access_verified_by_user", "rollback_plan_prepared",
              "dependency_map_confirmed_by_user", "connectors_inventory_confirmed_by_user"}
NAMES = {"recovery_verified", "firewall_ipv4_verified", "firewall_ipv6_verified", "other_paths_confirmed", "environment",
         "no_classical_fallback:deployment", "no_classical_fallback:backup"}


def confirm_on_tty(summary):
    """Show the summary and a one-time code on /dev/tty; True only if the human types the code back."""
    try:
        tty = open("/dev/tty", "r+")
    except OSError:
        sys.stderr.write("REFUSED: no controlling terminal. Consent must be given by a human at a terminal "
                         "(run this command yourself, e.g. with the `!` prefix in Claude Code).\n")
        return False
    code = secrets.token_hex(3)
    tty.write("\n=== CONSENT REQUEST ===\n%s\nType this code to GRANT, anything else to refuse: %s\n> " % (summary, code))
    tty.flush()
    ok = tty.readline().strip() == code
    tty.write("granted\n" if ok else "refused\n")
    return ok


def today():
    return datetime.date.today()


def _exc(path, store=None):
    with open(path) as f:
        e = json.load(f)
    need = ("algorithm", "scope", "service", "access_path", "operations", "reason", "risk_assessment", "expires", "removal_plan",
            "instance", "exposure", "grants")
    miss = [k for k in need if not e.get(k)]
    sc = e.get("scope") or {}
    miss += ["scope.%s" % k for k in ("server", "environment", "connection") if not sc.get(k)]
    if miss:
        raise SystemExit("exception is incomplete: missing %s" % ",".join(miss))
    if e["exposure"] not in ("loopback", "internal", "public"):
        raise SystemExit("exposure must be loopback, internal or public")
    if not isinstance(e["grants"], list) or not all(isinstance(g, dict) and g.get("kind") for g in e["grants"]):
        raise SystemExit("grants must be a list of {kind, ...} entries: one per violation the exception covers")
    for g in e["grants"]:
        if any(v in ("*", "any", "all") or (isinstance(v, str) and "*" in v) for v in g.values()):
            raise SystemExit("wildcards are not allowed in grants")
    e["approved_on"] = today().isoformat()          # the issue date is set HERE, from the clock, not by the agent
    plan = evidence.Trust(store).current_plan(sc["server"]) if store else None
    if not plan:
        raise SystemExit("no plan record for this server: run `evidence.py plan-set` first")
    e["plan_record"] = plan["id"]                   # bound to the current plan version by the ledger, not by the agent
    exp = pe.parse_day(e["expires"])
    if exp <= today() or (exp - today()).days > pe.load_db()["policy"]["exception_max_days"]:
        raise SystemExit("expiry must be in the future and within %d days" % pe.load_db()["policy"]["exception_max_days"])
    return e


def grant(a, confirm=None):
    """`confirm(summary) -> bool` is the human gate. Default: a code typed on /dev/tty. The isolated enforcer injects a TOTP check."""
    confirm = confirm or confirm_on_tty
    L = evidence.Ledger(a.store, "consents")
    base = {"granted_on": today().isoformat(), "granted_at": evidence.iso(evidence.now())}
    if a.what in ("exception", "decline", "public"):
        e = _exc(a.file, a.store)
        dg = evidence.Trust.exception_digest(e)
        scope = json.dumps({k: e[k] for k in ("algorithm", "scope", "service", "instance", "exposure", "grants", "access_path", "operations", "expires", "reason")}, indent=1)
        if a.what == "exception":
            msg = "ALLOW A VULNERABLE ALGORITHM (not post-quantum)\n%s\nRisk: %s\nRemoval plan: %s\nThis does NOT allow: classical KEX, public exposure, root login, " \
                  "unlimited forwarding, other servers, use after expiry." % (scope, e["risk_assessment"], e["removal_plan"])
            payload = {"digest": dg, "exception": e, "public_exposure": bool(a.public_exposure)}
            kind = "exception"
        elif a.what == "decline":
            if a.measure not in pe.load_db()["policy"]["required_compensating"]:
                raise SystemExit("unknown measure")
            msg = "DECLINE the compensating measure '%s' for this exception\n%s\nThe exception stays weaker without it." % (a.measure, scope)
            payload, kind = {"digest": dg, "measure": a.measure}, "decline"
        else:
            msg = "ALLOW PUBLIC AVAILABILITY of a vulnerable service\n%s\nAnyone on the internet could reach it." % scope
            payload, kind = {"digest": dg}, "public_exposure"
        body = dict(base, kind=kind, payload=payload, expires_on=e["expires"])
    elif a.what == "operation":
        if a.stage not in ("test", "upgrade", "verify", "rollback", "operate", "vulnerable") or not (a.server and a.plan_hash and a.command):
            raise SystemExit("need --server --stage(test|upgrade|verify|rollback|operate|vulnerable) --plan-hash --command")
        plan = evidence.Trust(a.store).current_plan(a.server)
        if not plan or plan["result"].get("plan_hash") != a.plan_hash:
            raise SystemExit("--plan-hash is not the CURRENT plan recorded in the ledger (evidence.py plan-set)")
        eff = operations.analyze(a.command)
        days = min(a.days if a.days != 30 else 1, 7)
        fx = "EFFECTS: unknown (not a typed operation; it will NOT be allowed as a transitional operation)" if not eff.known else \
            "EFFECTS: %d violation(s): %s" % (len(eff.violations), "; ".join(sorted("%s %s" % (v["kind"], {k: x for k, x in v.items() if k != "kind" and x is not None}) for v in eff.violations)) or "none")
        msg = "APPROVE ONE OPERATION on '%s' (stage %s, service %s, instance %s, plan %s, valid %d day(s)):\n    %s\n%s" % (
            a.server, a.stage, a.service or "-", a.instance or "-", a.plan_hash[:12], days, a.command, fx)
        files = operations.input_files(a.command)
        exp = getattr(a, "expected_files_hash", None)
        if exp is not None and (evidence.current_inputs_hash({"files": files}) if files else None) != exp:
            raise SystemExit("the files changed since this operation was proposed: not approved")
        body = dict(base, kind="operation", expires_on=(today() + datetime.timedelta(days=days)).isoformat(),
                    payload={"server": a.server, "stage": a.stage, "plan_hash": a.plan_hash, "plan_record": plan["id"], "command": a.command.strip(),
                             "service": a.service, "instance": a.instance,
                             "input_files_hash": evidence.current_inputs_hash({"files": files}) if files else None})
    elif a.what == "bind-node":
        if not a.server:
            raise SystemExit("--server required")
        here = evidence.node_id(a.store)
        if not here:
            raise SystemExit("this machine has no machine-id: its identity cannot be established, evidence stays UNKNOWN")
        msg = "BIND the alias '%s' to THIS machine (node %s). Evidence collected here will count for '%s' and for no other alias.\n" \
              "Confirm only if '%s' really is the machine you are sitting on." % (a.server, here, a.server, a.server)
        body = dict(base, kind="node_binding", payload={"server": a.server, "node": here}, expires_on=(today() + datetime.timedelta(days=min(a.days, 90))).isoformat())
    elif a.what == "gate":
        if a.name not in GATE_NAMES or not a.server:
            raise SystemExit("need --server and --name one of %s" % sorted(GATE_NAMES))
        plan = evidence.Trust(a.store).current_plan(a.server)
        if not plan:
            raise SystemExit("no plan record for this server")
        msg = "I CONFIRM (user statement): %s for server '%s' under plan %s. It is void when the plan changes." % (a.name, a.server, plan["result"]["plan_hash"][:12])
        body = dict(base, kind="gate", payload={"name": a.name, "server": a.server, "plan_record": plan["id"]}, expires_on=(today() + datetime.timedelta(days=1)).isoformat())
    elif a.what in ("attest", "measure"):
        if not a.server:
            raise SystemExit("--server required")
        days = min(a.days, 90)
        exp = (today() + datetime.timedelta(days=days)).isoformat()
        if a.what == "attest":
            if a.name not in NAMES:
                raise SystemExit("unknown attestation; one of %s" % sorted(NAMES))
            msg = "I CONFIRM (user statement, not technically verified): %s = %s for server '%s' (valid %d days)" % (a.name, a.value or "true", a.server, days)
            body = dict(base, kind="attestation", payload={"name": a.name, "server": a.server, "value": a.value or True}, expires_on=exp)
        else:
            msg = "I CONFIRM compensating measure '%s' is in place for '%s' (user statement)" % (a.measure, a.server)
            body = dict(base, kind="measure_attestation", payload={"measure": a.measure, "server": a.server}, expires_on=exp)
    else:
        raise SystemExit("unknown grant type")
    if not confirm(msg):
        return 1
    b = L.append(body)
    print("recorded %s (%s)" % (b["id"], b["kind"]))
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd")
    ap.add_argument("what", nargs="?")
    ap.add_argument("--store", default=".ssh-security")
    ap.add_argument("--file")
    ap.add_argument("--server")
    ap.add_argument("--name")
    ap.add_argument("--value")
    ap.add_argument("--measure")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--stage")
    ap.add_argument("--plan-hash")
    ap.add_argument("--command")
    ap.add_argument("--service")
    ap.add_argument("--instance")
    ap.add_argument("--public-exposure", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        ents, err = evidence.Ledger(a.store, "consents").read()
        print(err or "\n".join("%s %s granted=%s expires=%s" % (e["body"]["id"], e["body"]["kind"], e["body"]["granted_on"], e["body"].get("expires_on")) for e in ents))
        return 0
    if a.cmd == "grant":
        return grant(a)
    ap.error("unknown command")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
