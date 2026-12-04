#!/usr/bin/env python3
"""quantum-strict policy engine: ONE machine-readable policy (data/algorithms.json) for all checkers (stdlib only).

Evaluates evidence about a connection / infrastructure and returns the mandatory matrix, a security status
and a separate operational status. No network, no secrets. Missing evidence is UNKNOWN, never PASS.

Statuses: PASS FAIL UNKNOWN BLOCKED APPROVED_EXCEPTION PARTIAL NOT_APPLICABLE.
APPROVED_EXCEPTION is not PASS. Algorithms are classified by lookup in the database, never by name substrings.

  policy_engine.py evaluate EVIDENCE.json [--today YYYY-MM-DD]   exit 0 PASS, 1 APPROVED_EXCEPTION/PARTIAL, 2 otherwise
  policy_engine.py classify NAME [NAME ...]
"""
import datetime
import json
import os
import sys

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "algorithms.json")
PASS, FAIL, UNKNOWN, BLOCKED, EXC, PARTIAL, NA = "PASS", "FAIL", "UNKNOWN", "BLOCKED", "APPROVED_EXCEPTION", "PARTIAL", "NOT_APPLICABLE"
ROWS = ["PQ Key Exchange", "PQ Host Authentication", "PQ User Authentication", "PQ CA Signatures", "Symmetric Encryption",
        "Integrity Protection", "Classical Fallback Disabled", "Downgrade Protection", "Network Bypass Protection",
        "Effective Configuration", "Software Security", "Deployment Transport", "Backup Transport", "Recovery Access",
        "Approved Exceptions"]


def load_db(path=DATA):
    with open(path) as f:
        return json.load(f)


def lookup(name, db):
    return db["algorithms"].get(name) if isinstance(name, str) else None


def pq_safe(name, db):
    """True/False for known algorithms, None for unknown. PQ-safe: still secure if the classical half is fully broken."""
    a = lookup(name, db)
    if a is None:
        return None
    if a.get("quantum_vulnerable") or a.get("pq") not in ("hybrid", "pure"):
        return False
    return a["pq"] == "pure" or a.get("hybrid_both_required") is True


def _alg_status(name, db, what):
    if not name:
        return UNKNOWN, "no evidence of the %s actually used" % what
    s = pq_safe(name, db)
    if s is None:
        return UNKNOWN, "%s not in database: unknown algorithm, verify against official sources" % name
    if s:
        return PASS, "%s (post-quantum, safe if classical half is broken)" % name
    a = lookup(name, db)
    if a.get("pq") == "hybrid":
        return FAIL, "%s: hybrid does not guarantee security if the classical half is compromised" % name
    return FAIL, "%s: classical, not protection against a quantum adversary" % name


def parse_day(s):
    return datetime.date.fromisoformat(s) if isinstance(s, str) else s


def validate_exception(exc, algorithm, server, environment, connection, today, db=None):
    """Returns (status, reasons). status: APPROVED_EXCEPTION | FAIL | BLOCKED (expired) | NOT_APPLICABLE (other scope)."""
    db = db or load_db()
    pol = db["policy"]
    why = []
    sc = exc.get("scope") or {}
    if exc.get("algorithm") != algorithm or sc.get("server") != server or sc.get("environment") != environment \
            or sc.get("connection") != connection:
        return NA, ["exception scope (algorithm/server/environment/connection) does not match: not applicable here"]
    if exc.get("approved_by_user") is not True or not exc.get("approval_quote"):
        return FAIL, ["no explicit user approval recorded for this exception"]
    try:
        exp = parse_day(exc.get("expires"))
        if exp is None:
            raise ValueError
        if (exp - parse_day(exc.get("approved_on") or today)).days > pol["exception_max_days"]:
            why.append("exception longer than %d days (no open-ended exceptions)" % pol["exception_max_days"])
    except (TypeError, ValueError):
        return FAIL, ["exception has no valid expiry date"]
    if exp < parse_day(today):
        return BLOCKED, ["exception expired on %s: new operations blocked, re-review needed (access is not cut automatically)" % exp]
    if not exc.get("removal_plan"):
        why.append("no plan to remove the exception")
    comp = exc.get("compensating") or {}
    for m in pol["required_compensating"]:
        v = comp.get(m)
        if v is not True and not (isinstance(v, dict) and v.get("declined_confirmed") is True):
            why.append("compensating measure missing: %s" % m)
    if exc.get("public_exposure") and not exc.get("public_exposure_approved"):
        why.append("public exposure needs its own separate exceptional approval")
    for bad in exc.get("counted_as_pq", []):
        if bad in pol["not_pq_authentication"]:
            why.append("%s is not post-quantum authentication" % bad)
    return (FAIL, why) if why else (EXC, ["valid until %s" % exp])


def _find_exception(ev, algorithm, conn, today, db):
    best = None
    for exc in ev.get("exceptions", []):
        st, why = validate_exception(exc, algorithm, ev.get("server"), ev.get("environment"), conn, today, db)
        if st == NA:
            continue
        if st == EXC:
            return st, why
        best = best or (st, why)
    return best


def eval_connection(c, db, today, ev, conn, row_prefix=""):
    """Evaluate one connection's facts. Returns dict of (status, text) for kex/host/user/ca/cipher/mac."""
    res = {}
    for key, what in (("kex", "negotiated KEX"), ("host_sig", "host signature algorithm"), ("user_sig", "user signature algorithm")):
        st, txt = _alg_status(c.get(key), db, what)
        if key == "user_sig" and not c.get("user_sig") and c.get("auth_method") == "publickey":
            txt = "publickey succeeded but the signature algorithm is not proven (method != algorithm)"
        if st == FAIL and c.get(key):
            r = _find_exception(ev, c[key], conn, today, db)
            if r:
                st, txt = r[0], "%s; exception: %s" % (txt, "; ".join(r[1]))
        res[key] = (st, txt)
    if c.get("outcome") == "host_key_failed":
        res = {k: (BLOCKED, "host key mismatch: possible attack, stop and tell the user; never reset the host trust store") for k in res}
    elif c.get("mux_reused"):
        res = {k: (v[0] if v[0] in (FAIL, BLOCKED) else UNKNOWN, v[1] + "; connection reused via ControlMaster, not a fresh handshake") for k, v in res.items()}
    if c.get("outcome") == "host_key_failed":
        return res | {"ca": (BLOCKED, "host key mismatch"), "cipher": (BLOCKED, "host key mismatch"), "mac": (BLOCKED, "host key mismatch")}
    if c.get("host_cert") or c.get("user_cert"):
        ca = c.get("ca_sig")
        st, txt = _alg_status(ca, db, "CA signature algorithm")
        res["ca"] = (st, txt)
    else:
        res["ca"] = (NA, "no SSH certificates in use for this connection (plain keys)")
    cn = c.get("cipher")
    a = lookup(cn, db)
    if not cn:
        res["cipher"] = (UNKNOWN, "no evidence of cipher")
    elif a is None:
        res["cipher"] = (UNKNOWN, "%s unknown" % cn)
    elif a["class"] in ("production", "acceptable") and not a.get("quantum_vulnerable"):
        res["cipher"] = (PASS, cn)
    else:
        res["cipher"] = (FAIL, "%s is %s" % (cn, a["class"]))
    mac = c.get("mac")
    if cn and (lookup(cn, db) or {}).get("note", "").startswith("AEAD") and not mac:
        res["mac"] = (PASS, "AEAD cipher provides integrity")
    elif not mac:
        res["mac"] = (UNKNOWN, "no evidence of MAC")
    else:
        m = lookup(mac, db)
        res["mac"] = (UNKNOWN, "%s unknown" % mac) if m is None else \
            ((PASS, mac) if m["class"] in ("production", "acceptable") else (FAIL, "%s is %s" % (mac, m["class"])))
    return res


def eval_offers(ev, db):
    off = ev.get("offered")
    if not off:
        return UNKNOWN, "offered algorithm lists not collected"
    bad, unk = [], []
    for k in ("kex", "host_sig", "user_sig"):
        if k not in off:
            return UNKNOWN, "offered %s list not collected" % k
        for n in off[k]:
            s = pq_safe(n, db)
            if s is None:
                unk.append(n)
            elif s is False:
                bad.append(n)
    if bad:
        return FAIL, "classical algorithms still offered (fallback): %s" % ",".join(sorted(set(bad)))
    if unk:
        return UNKNOWN, "unknown algorithms offered: %s" % ",".join(sorted(set(unk)))
    return PASS, "only post-quantum algorithms are offered"


def eval_downgrade(ev, db):
    cl = ev.get("client_offered")
    if not cl or "kex" not in cl:
        return UNKNOWN, "client offer lists not collected"
    if ev.get("strict_host_key_checking") is not True:
        return (FAIL if ev.get("strict_host_key_checking") is False else UNKNOWN), "host key verification not proven enabled"
    for n in cl["kex"] + cl.get("host_sig", []) + cl.get("user_sig", []):
        if pq_safe(n, db) is not True:
            return FAIL, "client may negotiate non-PQ-safe %s: silent downgrade possible" % n
    if ev.get("optional_pq_flag"):
        return FAIL, "PQ transport depends on an optional flag/variable: absence means implicit classical fallback"
    return PASS, "client pins post-quantum algorithms only; strict host key checking"


def eval_paths(ev, db, today):
    paths = ev.get("access_paths")
    if not paths or ev.get("paths_complete") is not True:
        return UNKNOWN, "access path map is not complete (extra sshd, socket activation, IPv6, firewall, VPN, consoles...)"
    worst, notes = PASS, []
    for p in paths:
        classical = p.get("classical")
        if not classical:
            if p.get("public") and p.get("pq") is not True:
                worst, notes = FAIL, notes + ["%s: PQ not proven" % p.get("name")]
            continue
        if p.get("reachable_outside_tunnel") or (p.get("public") and not p.get("public_exposure_approved")):
            worst = FAIL; notes.append("%s: classical SSH reachable publicly or outside the tunnel (incl. IPv6: %s)" % (p.get("name"), p.get("ipv6_open")))
            continue
        if p.get("ipv6_open") and not p.get("ipv6_firewalled", True):
            worst = FAIL; notes.append("%s: IPv6 path open" % p.get("name")); continue
        if p.get("via_tunnel"):
            t = p.get("tunnel") or {}
            tr = eval_connection(t, db, today, ev, p.get("name"))
            if any(tr[k][0] != PASS for k in ("kex", "host_sig", "user_sig")):
                worst = FAIL; notes.append("%s: tunnel itself is not fully post-quantum (kex/host/user)" % p.get("name")); continue
        r = _find_exception(ev, p.get("algorithm"), p.get("name"), today, db)
        if not r or r[0] == FAIL:
            worst = FAIL; notes.append("%s: classical path without a valid exception%s" % (p.get("name"), "" if not r else " (%s)" % "; ".join(r[1])))
        elif r[0] == BLOCKED:
            worst = BLOCKED if worst != FAIL else worst; notes.append("%s: %s" % (p.get("name"), r[1][0]))
        elif worst == PASS:
            worst = EXC; notes.append("%s: classical path under approved exception" % p.get("name"))
    return worst, "; ".join(notes) or "no classical access path outside policy"


def eval_transport(t, db, today, ev, name):
    if t is None:
        return UNKNOWN, "%s transport not examined" % name
    if t.get("not_applicable_reason"):
        return NA, t["not_applicable_reason"]
    if t.get("supports_pq") is False:
        return BLOCKED, "endpoint cannot do the required PQ algorithms: operation blocked, no classical fallback"
    if t.get("fallback_to_classical"):
        return FAIL, "falls back to classical connection when PQ is unavailable"
    r = eval_connection(t, db, today, ev, name)
    sts = [r[k][0] for k in ("kex", "host_sig", "user_sig", "ca")]
    for s in (FAIL, BLOCKED, UNKNOWN, EXC):
        if s in sts:
            return s, "; ".join(r[k][1] for k in ("kex", "host_sig", "user_sig", "ca") if r[k][0] == s)
    return PASS, "post-quantum KEX and authentication proven"


def overall(rows):
    sts = [s for _, _, _, s in rows if s != NA]
    core = [s for n, _, _, s in rows if n in ROWS[:3]]
    if FAIL in sts:
        sec = PARTIAL if PASS in core and FAIL not in core else FAIL
    elif BLOCKED in sts:
        sec = BLOCKED
    elif UNKNOWN in sts:
        sec = UNKNOWN
    elif EXC in sts:
        sec = EXC
    else:
        sec = PASS
    if sec == PASS:
        op = "ALLOWED"
    elif sec == EXC:
        op = "ALLOWED_BY_OWNER_EXCEPTION"
    else:
        op = "BLOCKED_FOR_NEW_OPERATIONS"
    return sec, op


def evaluate(ev, today=None, db=None):
    db = db or load_db()
    today = parse_day(today) if today else datetime.date.today()
    conn = ev.get("connection") or {}
    c = eval_connection(conn, db, today, ev, conn.get("name", "primary"))
    rows = {}
    rows["PQ Key Exchange"] = c["kex"]
    rows["PQ Host Authentication"] = c["host_sig"]
    rows["PQ User Authentication"] = c["user_sig"]
    rows["PQ CA Signatures"] = c["ca"]
    rows["Symmetric Encryption"] = c["cipher"]
    rows["Integrity Protection"] = c["mac"]
    rows["Classical Fallback Disabled"] = eval_offers(ev, db)
    rows["Downgrade Protection"] = eval_downgrade(ev, db)
    rows["Network Bypass Protection"] = eval_paths(ev, db, today)
    cfg = ev.get("effective_config")
    if not cfg or cfg.get("include_match_resolved") is not True:
        rows["Effective Configuration"] = (UNKNOWN, "effective configuration (Include/Match/user) not resolved")
    elif cfg.get("insecure"):
        rows["Effective Configuration"] = (FAIL, "insecure setting via effective config: %s" % ",".join(cfg["insecure"]))
    else:
        rows["Effective Configuration"] = (PASS, "effective configuration resolved and clean")
    sw = ev.get("software") or {}
    if sw.get("running_matches_verified") is False:
        rows["Software Security"] = (FAIL, "running process does not match the verified binary")
    elif sw.get("version_ok") is False:
        rows["Software Security"] = (FAIL, "known vulnerabilities not patched (checked with backports)")
    elif sw.get("version_ok") is True and sw.get("running_matches_verified") is True:
        rows["Software Security"] = (PASS, "patched (backports considered) and running binary matches")
    else:
        rows["Software Security"] = (UNKNOWN, "patch status or running binary not verified")
    rows["Deployment Transport"] = eval_transport(ev.get("deployment"), db, today, ev, "deployment")
    rows["Backup Transport"] = eval_transport(ev.get("backup"), db, today, ev, "backup")
    rec = ev.get("recovery")
    if ev.get("closing_last_access") and rec is not True:
        rows["Recovery Access"] = (BLOCKED, "closing the last working access without a verified independent recovery path")
    elif rec is True:
        rows["Recovery Access"] = (PASS, "independent recovery verified by the user")
    else:
        rows["Recovery Access"] = (UNKNOWN, "independent recovery not verified")
    excs = ev.get("exceptions", [])
    if not excs:
        rows["Approved Exceptions"] = (NA, "no exceptions requested")
    else:
        sts = []
        for e in excs:
            s, w = validate_exception(e, e.get("algorithm"), (e.get("scope") or {}).get("server"), (e.get("scope") or {}).get("environment"),
                                      (e.get("scope") or {}).get("connection"), today, db)
            sts.append((s, w))
        worst = next((s for s in (FAIL, BLOCKED) if any(x[0] == s for x in sts)), EXC)
        rows["Approved Exceptions"] = (worst, "; ".join(w for _, ws in sts for w in ws))
    # stale/missing research cannot yield a positive result
    chk = ev.get("sources_checked")
    stale = True
    try:
        stale = (today - parse_day(chk)).days > db["policy"]["max_source_age_days"]
    except (TypeError, ValueError):
        pass
    out = [(n, rows[n][1], "fresh sources" if not stale else "sources stale/missing", rows[n][0]) for n in ROWS]
    sec, op = overall(out)
    note = None
    if stale and sec in (PASS, EXC):
        sec, op, note = UNKNOWN, "BLOCKED_FOR_NEW_OPERATIONS", "official sources not (re)checked within %d days and no local proof replaces them" % db["policy"]["max_source_age_days"]
    return {"matrix": out, "security_status": sec, "operational_status": op, "note": note}


def research_needed(claim_date, today=None, db=None):
    """A stored 'unsupported/not available' claim older than the allowed age is a prompt to research, never a reason to refuse."""
    db = db or load_db()
    today = parse_day(today) if today else datetime.date.today()
    age = (today - parse_day(claim_date)).days
    return "RESEARCH_REQUIRED" if age > db["policy"]["max_source_age_days"] else "FRESH"


def render(res):
    lines = ["| Check | Result | Evidence | Status |", "|---|---|---|---|"]
    for n, r, e, s in res["matrix"]:
        lines.append("| %s | %s | %s | %s |" % (n, r.replace("|", "/"), e, s))
    lines.append("")
    lines.append("Security status: %s" % res["security_status"])
    lines.append("Operational status: %s" % res["operational_status"])
    if res["note"]:
        lines.append("Note: " + res["note"])
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) >= 2 and argv[0] == "classify":
        db = load_db()
        for n in argv[1:]:
            s = pq_safe(n, db)
            print("%s: %s" % (n, {True: "PQ-safe", False: "not PQ-safe", None: "UNKNOWN"}[s]))
        return 0
    if len(argv) >= 2 and argv[0] == "evaluate":
        today = argv[argv.index("--today") + 1] if "--today" in argv else None
        with open(argv[1]) as f:
            res = evaluate(json.load(f), today)
        sys.stdout.write(render(res))
        return {PASS: 0, EXC: 1, PARTIAL: 1}.get(res["security_status"], 2)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
