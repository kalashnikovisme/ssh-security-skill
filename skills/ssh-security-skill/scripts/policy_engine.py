#!/usr/bin/env python3
"""quantum-strict policy engine v3: ONE machine-readable policy (data/algorithms.json) for all checkers (stdlib only).

Fail-closed by construction:
  * strict input schema: wrong type / missing / empty / contradictory data -> UNKNOWN or BLOCKED, never PASS
  * algorithms are classified by lookup AND by ROLE (a KEX name is not a signature; a signature is not a cipher)
  * hybrid KEX (combiner binds both secrets) and hybrid signatures (PQ component must verify) are separate rules
  * a PASS needs TRUSTED provenance (records produced by scripts/evidence.py); a hand-written JSON can never PASS
  * exceptions are checked against the consent ledger (scripts/consent.py), not against fields the agent can write

Statuses: PASS FAIL UNKNOWN BLOCKED APPROVED_EXCEPTION PARTIAL NOT_APPLICABLE. Only PASS (and, for owner exceptions,
APPROVED_EXCEPTION) allows operations; every other status exits non-zero.

  policy_engine.py evaluate-store --store DIR --server ALIAS [--today YYYY-MM-DD]   evidence from the verified store
  policy_engine.py evaluate EVIDENCE.json [--today YYYY-MM-DD]                      UNVERIFIED input: informative, never PASS
  policy_engine.py classify ROLE NAME [NAME ...]                                    ROLE: kex host_sig user_sig ca_sig cipher mac
  exit codes: 0 PASS | 1 APPROVED_EXCEPTION | 2 PARTIAL/FAIL | 3 UNKNOWN | 4 BLOCKED | 5 invalid input
"""
import datetime
import json
import os
import sys

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "algorithms.json")
PASS, FAIL, UNKNOWN, BLOCKED, EXC, PARTIAL, NA = "PASS", "FAIL", "UNKNOWN", "BLOCKED", "APPROVED_EXCEPTION", "PARTIAL", "NOT_APPLICABLE"
ROLES = ("kex", "host_sig", "user_sig", "ca_sig", "cipher", "mac")
ROWS = ["PQ Key Exchange", "PQ Host Authentication", "PQ User Authentication", "PQ CA Signatures", "Symmetric Encryption",
        "Integrity Protection", "Classical Fallback Disabled", "Downgrade Protection", "Network Bypass Protection",
        "Effective Configuration", "Software Security", "Deployment Transport", "Backup Transport", "Recovery Access",
        "Approved Exceptions"]
EXIT = {PASS: 0, EXC: 1, PARTIAL: 2, FAIL: 2, UNKNOWN: 3, BLOCKED: 4}
KNOWN_AUTH = ("publickey", "password", "keyboard-interactive", "hostbased", "gssapi-with-mic", "gssapi-keyex", "none")
CORE = ("kex", "host_sig", "user_sig")


def load_db(path=DATA):
    with open(path) as f:
        return json.load(f)


def parse_day(s):
    if isinstance(s, datetime.datetime):
        return s.date()
    if isinstance(s, datetime.date):
        return s
    if isinstance(s, str):
        return datetime.date.fromisoformat(s)
    raise TypeError("not a date")


def lookup(name, db):
    return db["algorithms"].get(name) if isinstance(name, str) else None


# ---------------------------------------------------------------- role-aware classification
def pq_safe(name, db, role):
    """True / False / None(unknown or WRONG ROLE -> None). `role` is mandatory: category must match purpose.

    kex      : hybrid|pure AND not quantum_vulnerable AND (pure OR combiner_binds_both)
    *_sig    : hybrid|pure AND not quantum_vulnerable AND (pure OR pq_component_verified_required)
    """
    if role not in ("kex", "host_sig", "user_sig", "ca_sig"):
        raise ValueError("pq_safe role must be kex/host_sig/user_sig/ca_sig")
    a = lookup(name, db)
    if a is None or role not in a.get("roles", []):
        return None
    if a.get("quantum_vulnerable") is not False or a.get("pq") not in ("hybrid", "pure"):
        return False
    if a["pq"] == "pure":
        return True
    return a.get("combiner_binds_both") is True if role == "kex" else a.get("pq_component_verified_required") is True


def _alg_status(name, role, db, what):
    if not isinstance(name, str) or not name:
        return UNKNOWN, "no evidence of the %s actually used" % what
    a = lookup(name, db)
    if a is None:
        return UNKNOWN, "%s not in database: unknown algorithm, verify against official sources" % name
    if role not in a.get("roles", []):
        return FAIL, "%s is a %s algorithm, not valid as %s (wrong category)" % (name, a.get("category"), what)
    if pq_safe(name, db, role):
        return PASS, "%s (post-quantum; safe if the classical half is broken)" % name
    if a.get("pq") == "hybrid":
        return FAIL, "%s: hybrid without proven both-required property" % name
    return FAIL, "%s: classical, no protection against a quantum adversary" % name


def sym_status(name, role, db):
    a = lookup(name, db)
    if not isinstance(name, str) or not name:
        return UNKNOWN, "no evidence of %s" % role
    if a is None:
        return UNKNOWN, "%s unknown" % name
    if role not in a.get("roles", []):
        return FAIL, "%s is a %s algorithm, not a %s (wrong category)" % (name, a.get("category"), role)
    if a["class"] in ("production", "acceptable") and not a.get("quantum_vulnerable"):
        return PASS, name
    return FAIL, "%s is %s" % (name, a["class"])


# ---------------------------------------------------------------- schema
def _is_str(x):
    return isinstance(x, str) and bool(x.strip())


def _is_list(x):
    return isinstance(x, list) and len(x) > 0 and all(_is_str(i) for i in x)


def validate_conn(c, where):
    """Return list of schema errors for one connection record."""
    if not isinstance(c, dict):
        return ["%s: must be an object" % where]
    if c.get("outcome") == "host_key_failed":      # a host key mismatch is BLOCKED whatever else is missing
        return []
    e = []
    for k in ("kex", "host_sig"):
        if not _is_str(c.get(k)):
            e.append("%s.%s: required non-empty string" % (where, k))
    for k in ("auth_final_success", "mux_reused", "mux_disabled"):
        if not isinstance(c.get(k), bool):
            e.append("%s.%s: required boolean" % (where, k))
    if c.get("outcome") not in ("authenticated", "auth_denied", "host_key_failed", "unreachable", "no_algorithm_overlap", "unknown"):
        e.append("%s.outcome: required known value" % where)
    for d in ("cipher_c2s", "cipher_s2c"):
        v = c.get(d)
        if not isinstance(v, dict) or not _is_str(v.get("cipher")) or "mac" not in v or not (v.get("mac") is None or _is_str(v.get("mac"))):
            e.append("%s.%s: required {cipher: str, mac: str|null}" % (where, d))
    st = c.get("auth_stages")
    if not isinstance(st, list) or not st:
        e.append("%s.auth_stages: required non-empty list" % where)
    else:
        for i, s in enumerate(st):
            if not isinstance(s, dict) or s.get("method") not in KNOWN_AUTH or not isinstance(s.get("succeeded"), bool) \
                    or not isinstance(s.get("signature_performed"), bool):
                e.append("%s.auth_stages[%d]: need method(known), succeeded(bool), signature_performed(bool)" % (where, i))
            elif s["signature_performed"] and not (s.get("sig_algorithm") is None or _is_str(s["sig_algorithm"])):
                e.append("%s.auth_stages[%d].sig_algorithm must be str|null" % (where, i))
    for k in ("host_cert", "user_cert"):
        v = c.get(k)
        if not isinstance(v, dict) or not isinstance(v.get("present"), bool) or "ca_sig" not in v or not (v.get("ca_sig") is None or _is_str(v.get("ca_sig"))):
            e.append("%s.%s: required {present: bool, ca_sig: str|null} (missing info is NOT 'no certificate')" % (where, k))
        elif v["present"] is False and v.get("ca_sig") is not None:
            e.append("%s.%s: contradictory (no certificate present but a CA signature algorithm is given)" % (where, k))
    return e


def validate(ev):
    if not isinstance(ev, dict):
        return ["evidence must be a JSON object"]
    e = []
    if ev.get("schema") != 3:
        e.append("schema must be 3")
    for k in ("server", "environment"):
        if not _is_str(ev.get(k)):
            e.append("%s: required non-empty string" % k)
    if ev.get("connection") is None:
        e.append("connection: required")
    else:
        e += validate_conn(ev["connection"], "connection")
    for k in ("deployment", "backup"):
        t = ev.get(k)
        if isinstance(t, dict) and not t.get("not_applicable_reason") and t.get("supports_pq") is not False:
            e += validate_conn(t, k)
    if "exceptions" in ev and not isinstance(ev["exceptions"], list):
        e.append("exceptions: must be a list")
    return e


# ---------------------------------------------------------------- connection
def eval_auth(c, db):
    """All authentication stages (multi-step / MFA). Offered != accepted != performed: only performed signatures count."""
    if c.get("outcome") != "authenticated" or c.get("auth_final_success") is not True:
        return UNKNOWN, "no proof of a successful final authentication"
    stages = c["auth_stages"]
    if not any(s["succeeded"] for s in stages):
        return UNKNOWN, "no authentication stage succeeded"
    pk_pq_ok, notes = False, []
    for i, s in enumerate(stages):
        m = s["method"]
        if m == "publickey":
            if not s["signature_performed"]:
                if s["succeeded"]:
                    return UNKNOWN, "stage %d: publickey succeeded without proof that a signature was performed (accepted != used)" % i
                continue
            st, why = _alg_status(s.get("sig_algorithm"), "user_sig", db, "performed user signature")
            if st != PASS:
                return st, "stage %d: %s" % (i, why)
            pk_pq_ok = pk_pq_ok or s["succeeded"]
        elif s["succeeded"] and m in ("hostbased", "gssapi-with-mic", "gssapi-keyex", "none"):
            return FAIL, "stage %d: %s authentication is not covered by post-quantum signatures" % (i, m)
        elif s["succeeded"]:
            notes.append("stage %d %s: extra factor only (not PQ authentication)" % (i, m))
    if not pk_pq_ok:
        return FAIL, "no successful post-quantum publickey stage (password / keyboard-interactive / MFA alone is not PQ authentication)"
    return PASS, "; ".join(["all performed signatures post-quantum"] + notes)


def eval_cert(c, key, db, what):
    v = c.get(key)
    if not isinstance(v, dict) or not isinstance(v.get("present"), bool):
        return UNKNOWN, "no information about %s certificate (missing is not 'absent')" % what
    if not v["present"]:
        return NA, "no %s certificate (proven by the collector)" % what
    st, why = _alg_status(v.get("ca_sig"), "ca_sig", db, "%s CA signature algorithm (CA key type is not proof of its signature algorithm)" % what)
    return st, why


def eval_connection(c, db, today, ev, conn, trusted_exc=None):
    """Evaluate one connection. Returns dict row-key -> (status, text)."""
    res = {}
    if not isinstance(c, dict):
        return {k: (UNKNOWN, "no connection evidence") for k in ("kex", "host_sig", "user_sig", "ca", "cipher", "mac", "auth")}
    errs = validate_conn(c, conn)
    if errs and c.get("outcome") != "host_key_failed":
        return {k: (UNKNOWN, "invalid evidence: " + "; ".join(errs[:3])) for k in ("kex", "host_sig", "user_sig", "ca", "cipher", "mac", "auth")}
    if c["outcome"] == "host_key_failed":
        return {k: (BLOCKED, "host key mismatch: possible attack, stop; never reset the host trust store") for k in
                ("kex", "host_sig", "user_sig", "ca", "cipher", "mac", "auth")}
    res["kex"] = _alg_status(c.get("kex"), "kex", db, "KEX")
    res["host_sig"] = _alg_status(c.get("host_sig"), "host_sig", db, "host signature")
    ast, atxt = eval_auth(c, db)
    res["auth"] = (ast, atxt)
    res["user_sig"] = (ast, atxt)
    # CA signatures: host and user certificate independently
    hs, ht = eval_cert(c, "host_cert", db, "host")
    us, ut = eval_cert(c, "user_cert", db, "user")
    sts = [hs, us]
    if UNKNOWN in sts:
        res["ca"] = (UNKNOWN, "; ".join(t for s, t in ((hs, ht), (us, ut)) if s == UNKNOWN))
    elif FAIL in sts:
        res["ca"] = (FAIL, "; ".join(t for s, t in ((hs, ht), (us, ut)) if s == FAIL))
    elif sts == [NA, NA]:
        res["ca"] = (NA, "no SSH certificates in use (proven)")
    else:
        res["ca"] = (PASS, "host: %s | user: %s" % (ht, ut))
    # symmetric: BOTH directions
    for key, field in (("cipher", "cipher"), ("mac", "mac")):
        parts = []
        for d in ("cipher_c2s", "cipher_s2c"):
            v = c[d]
            name = v["cipher"]
            if key == "cipher":
                parts.append(sym_status(name, "cipher", db))
            else:
                aead = (lookup(name, db) or {}).get("note", "").startswith("AEAD")
                if v["mac"] is None and aead:
                    parts.append((PASS, "AEAD cipher %s provides integrity" % name))
                elif v["mac"] is None:
                    parts.append((UNKNOWN, "no MAC evidence for non-AEAD cipher %s" % name))
                else:
                    parts.append(sym_status(v["mac"], "mac", db))
        bad = next((p for s in (FAIL, UNKNOWN) for p in parts if p[0] == s), None)
        res[key] = bad if bad else (PASS, "%s (both directions)" % parts[0][1])
    if c["mux_reused"] or c["mux_disabled"] is not True:
        res = {k: (v[0] if v[0] in (FAIL, BLOCKED) else UNKNOWN, v[1] + "; session may reuse an earlier (possibly classical) ControlMaster: not a fresh handshake")
               for k, v in res.items()}
    # exceptions can only convert a FAIL of a concrete classical algorithm
    for key, alg in (("kex", c.get("kex")), ("host_sig", c.get("host_sig"))):
        if res[key][0] == FAIL and trusted_exc is not None:
            r = _find_exception(ev, alg, conn, today, db, trusted_exc)
            if r:
                res[key] = (r[0], "%s; exception: %s" % (res[key][1], "; ".join(r[1])))
    return res


def eval_offers(ev, db):
    off = ev.get("offered")
    if not isinstance(off, dict):
        return UNKNOWN, "offered algorithm lists not collected"
    bad, unk = [], []
    for k in CORE:
        if not _is_list(off.get(k)):
            return UNKNOWN, "offered %s list missing or empty (an empty list is not proof)" % k
        for n in off[k]:
            s = pq_safe(n, db, k)
            if s is None:
                unk.append(n)
            elif s is False:
                bad.append(n)
    if bad:
        return FAIL, "classical algorithms still offered (fallback): %s" % ",".join(sorted(set(bad)))
    if unk:
        return UNKNOWN, "unknown or wrong-category algorithms offered: %s" % ",".join(sorted(set(unk)))
    return PASS, "only post-quantum algorithms are offered"


def eval_downgrade(ev, db):
    cl = ev.get("client_offered")
    if not isinstance(cl, dict):
        return UNKNOWN, "client offer lists not collected"
    for k in CORE:
        if not _is_list(cl.get(k)):
            return UNKNOWN, "client %s list missing or empty" % k
    s = ev.get("strict_host_key_checking")
    if s is not True:
        return (FAIL if s is False else UNKNOWN), "host key verification not proven enabled"
    if not isinstance(ev.get("optional_pq_flag"), bool):
        return UNKNOWN, "optional_pq_flag not collected"
    if ev["optional_pq_flag"]:
        return FAIL, "PQ transport depends on an optional flag/variable: absence means implicit classical fallback"
    for k in CORE:
        for n in cl[k]:
            if pq_safe(n, db, k) is not True:
                return FAIL, "client may negotiate non-PQ-safe/unknown %s (%s): silent downgrade possible" % (n, k)
    return PASS, "client pins post-quantum algorithms only; strict host key checking"


def eval_paths(ev, db, today, trusted_exc):
    paths = ev.get("access_paths")
    pp = ev.get("paths_proof")
    if not isinstance(paths, list) or not paths or not isinstance(pp, dict):
        return UNKNOWN, "access path map or its proof is missing"
    need = ("listeners_ipv4", "listeners_ipv6", "firewall_ipv4", "firewall_ipv6")
    missing = [k for k in need if pp.get(k) is not True]
    if missing or pp.get("other_paths_user_confirmed") is not True:
        return UNKNOWN, "path map incomplete: missing proof %s%s (listeners/firewall for IPv4 and IPv6 by the collector; VPN/consoles by a user attestation)" % (
            ",".join(missing) or "-", "" if pp.get("other_paths_user_confirmed") is True else "; no user-confirmed other paths")
    worst, notes = PASS, []

    def bump(s):
        nonlocal worst
        order = [PASS, EXC, UNKNOWN, BLOCKED, FAIL]
        if order.index(s) > order.index(worst):
            worst = s
    for p in paths:
        nm = p.get("name") if isinstance(p, dict) else None
        if not isinstance(p, dict) or not _is_str(nm) or not isinstance(p.get("classical"), bool) \
                or not isinstance(p.get("public"), bool) or not isinstance(p.get("reachable_outside_tunnel"), bool) \
                or not isinstance(p.get("ipv6_open"), bool) or not isinstance(p.get("ipv6_firewalled"), bool):
            bump(UNKNOWN); notes.append("%s: path record incomplete or wrongly typed" % (nm or "?")); continue
        if p["ipv6_open"] and not p["ipv6_firewalled"]:
            bump(FAIL); notes.append("%s: IPv6 path open and not firewalled" % nm); continue
        if not p["classical"]:
            r = eval_connection(p.get("connection"), db, today, ev, nm)
            if any(r[k][0] not in (PASS, NA) for k in ("kex", "host_sig", "user_sig", "ca", "cipher", "mac")):
                bump(UNKNOWN if p.get("connection") is None else FAIL)
                notes.append("%s: claimed post-quantum, but its connection proof does not show it" % nm)
            continue
        if p["reachable_outside_tunnel"] or p["public"]:
            if not (p["public"] and _public_approved(ev, nm, p.get("algorithm"), today, db, trusted_exc)):
                bump(FAIL); notes.append("%s: classical SSH reachable publicly or outside the tunnel" % nm); continue
        if p.get("jit") is True:
            # on-demand legacy console path (do_console.py): never PASS, never "tunnelled"; only an exception makes it APPROVED_EXCEPTION
            r = _find_exception(ev, p.get("algorithm"), nm, today, db, trusted_exc)
            if r and r[0] == EXC:
                bump(EXC); notes.append("%s: on-demand classical console path under approved exception (not a substitute for post-quantum cryptography)" % nm)
            else:
                bump(BLOCKED if r and r[0] == BLOCKED else FAIL)
                notes.append("%s: on-demand classical console path without a valid exception%s" % (nm, "" if not r else " (%s)" % "; ".join(r[1])))
            continue
        if p.get("via_tunnel") is True:
            tr = eval_connection(p.get("tunnel"), db, today, ev, nm)
            if any(tr[k][0] not in (PASS, NA) for k in ("kex", "host_sig", "user_sig", "ca", "cipher", "mac")):
                bump(FAIL); notes.append("%s: outer tunnel is not fully post-quantum (kex/host/user/CA/cipher/mac)" % nm); continue
        else:
            bump(FAIL); notes.append("%s: classical path without a proven post-quantum tunnel" % nm); continue
        r = _find_exception(ev, p.get("algorithm"), nm, today, db, trusted_exc)
        if not r or r[0] == FAIL:
            bump(FAIL); notes.append("%s: classical path without a valid exception%s" % (nm, "" if not r else " (%s)" % "; ".join(r[1])))
        elif r[0] == BLOCKED:
            bump(BLOCKED); notes.append("%s: %s" % (nm, r[1][0]))
        else:
            bump(EXC); notes.append("%s: classical path under approved exception" % nm)
    return worst, "; ".join(notes) or "no classical access path outside policy"


def eval_transport(t, db, today, ev, name, trusted_exc):
    if t is None:
        return UNKNOWN, "%s transport not examined" % name
    if not isinstance(t, dict):
        return UNKNOWN, "%s transport record invalid" % name
    if t.get("not_applicable_reason"):
        return NA, str(t["not_applicable_reason"])
    if t.get("supports_pq") is False:
        return BLOCKED, "endpoint cannot do the required PQ algorithms: operation blocked, no classical fallback"
    if not isinstance(t.get("fallback_to_classical"), bool):
        return UNKNOWN, "no proof whether %s falls back to a classical connection" % name
    if t["fallback_to_classical"]:
        return FAIL, "falls back to classical connection when PQ is unavailable"
    r = eval_connection(t, db, today, ev, name, trusted_exc)
    keys = ("kex", "host_sig", "user_sig", "ca", "cipher", "mac")
    sts = [r[k][0] for k in keys]
    for s in (FAIL, BLOCKED, UNKNOWN, EXC):
        if s in sts:
            return s, "; ".join(r[k][1] for k in keys if r[k][0] == s)
    return PASS, "post-quantum KEX, authentication, cipher and MAC proven"


# ---------------------------------------------------------------- exceptions (checked against the consent ledger)
def _public_approved(ev, name, alg, today, db, trusted_exc):
    for x in (ev.get("exceptions") or []):
        if isinstance(x, dict) and x.get("algorithm") == alg and (x.get("scope") or {}).get("connection") == name \
                and x.get("public_exposure_consent_id"):
            if trusted_exc and trusted_exc.public_consent_ok(x["public_exposure_consent_id"], x, today):
                return True
    return False


def validate_exception(exc, algorithm, server, environment, connection, today, db=None, ledger=None):
    """(status, reasons). status: APPROVED_EXCEPTION | FAIL | BLOCKED (expired) | NOT_APPLICABLE (other scope).

    Without a consent ledger NOTHING is approved: approved_by_user / approval_quote / declined_confirmed fields
    written into JSON are not evidence of consent (the agent can write them)."""
    db = db or load_db()
    pol = db["policy"]
    sc = exc.get("scope") if isinstance(exc, dict) else None
    if not isinstance(sc, dict):
        return FAIL, ["exception has no scope"]
    if exc.get("algorithm") != algorithm or sc.get("server") != server or sc.get("environment") != environment \
            or sc.get("connection") != connection:
        return NA, ["exception scope (algorithm/server/environment/connection) does not match: not applicable here"]
    why = []
    for k in ("service", "access_path", "operations", "reason", "risk_assessment", "removal_plan"):
        if not exc.get(k):
            why.append("exception field missing: %s" % k)
    try:
        issued, exp, td = parse_day(exc.get("approved_on")), parse_day(exc.get("expires")), parse_day(today)
    except (TypeError, ValueError):
        return FAIL, ["exception needs a valid approved_on (issue date) and expires date"]
    if issued > td:
        return FAIL, ["exception issue date %s is in the future" % issued]
    if exp <= issued:
        return FAIL, ["exception expires before it is issued"]
    if (exp - issued).days > pol["exception_max_days"]:
        why.append("exception longer than %d days (no open-ended exceptions)" % pol["exception_max_days"])
    if exp < td:
        return BLOCKED, ["exception expired on %s: new operations blocked, re-review needed (access is not cut automatically)" % exp]
    if ledger is None:
        return FAIL, ["no consent ledger: user consent cannot be verified (JSON fields are not consent)"]
    cid = exc.get("consent_id")
    ok, cwhy = ledger.exception_consent_ok(cid, exc)
    if not ok:
        return FAIL, ["consent not verified: " + cwhy]
    comp = exc.get("compensating")
    if not isinstance(comp, dict):
        comp = {}
    for m in pol["required_compensating"]:
        v = comp.get(m)
        if not isinstance(v, dict):
            why.append("compensating measure not evidenced: %s" % m)
        elif v.get("evidence_id"):
            if not ledger.evidence_ok(v["evidence_id"], m, server):
                why.append("compensating measure %s: evidence record missing/stale/not verified" % m)
        elif v.get("attestation_consent_id"):
            if not ledger.measure_attestation_ok(v["attestation_consent_id"], m, server):
                why.append("compensating measure %s: user attestation missing/expired (user-confirmed, not technically verified)" % m)
        elif v.get("decline_consent_id"):
            if not ledger.decline_ok(v["decline_consent_id"], m, exc):
                why.append("compensating measure %s: decline not confirmed by the user in the consent ledger" % m)
        else:
            why.append("compensating measure not evidenced: %s" % m)
    if exc.get("public_exposure") and not (exc.get("public_exposure_consent_id")
                                           and ledger.public_consent_ok(exc["public_exposure_consent_id"], exc, today)):
        why.append("public exposure needs its own separate consent")
    for bad in exc.get("counted_as_pq", []) or []:
        if bad in pol["not_pq_authentication"]:
            why.append("%s is not post-quantum authentication" % bad)
    return (FAIL, why) if why else (EXC, ["valid until %s (consent verified)" % exp])


def _find_exception(ev, algorithm, conn, today, db, ledger):
    best = None
    for exc in ev.get("exceptions") or []:
        if not isinstance(exc, dict):
            continue
        st, why = validate_exception(exc, algorithm, ev.get("server"), ev.get("environment"), conn, today, db, ledger)
        if st == NA:
            continue
        if st == EXC:
            return st, why
        best = best or (st, why)
    return best


# ---------------------------------------------------------------- aggregate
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
    op = "ALLOWED" if sec == PASS else "ALLOWED_BY_OWNER_EXCEPTION" if sec == EXC else "BLOCKED_FOR_NEW_OPERATIONS"
    return sec, op


def evaluate(ev, today=None, db=None, trusted=False, ledger=None):
    """`trusted` is True only when `ev` was assembled by scripts/evidence.py from verified records.
    Any internal error is fail-closed: it returns an INVALID_INPUT/UNKNOWN result, never a crash that a caller could mistake for success."""
    try:
        return _evaluate(ev, today, db, trusted, ledger)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as ex:
        return _invalid(["internal error while evaluating (%s): treated as invalid input" % ex.__class__.__name__])


def _evaluate(ev, today, db, trusted, ledger):
    db = db or load_db()
    try:
        today = parse_day(today) if today else datetime.date.today()
    except (TypeError, ValueError):
        return _invalid(["today: invalid date"])
    errs = validate(ev)
    if errs:
        return _invalid(errs)
    conn = ev["connection"]
    c = eval_connection(conn, db, today, ev, conn.get("name", "primary"), ledger)
    rows = {"PQ Key Exchange": c["kex"], "PQ Host Authentication": c["host_sig"], "PQ User Authentication": c["user_sig"],
            "PQ CA Signatures": c["ca"], "Symmetric Encryption": c["cipher"], "Integrity Protection": c["mac"],
            "Classical Fallback Disabled": eval_offers(ev, db), "Downgrade Protection": eval_downgrade(ev, db),
            "Network Bypass Protection": eval_paths(ev, db, today, ledger)}
    cfg = ev.get("effective_config")
    if not isinstance(cfg, dict) or cfg.get("include_match_resolved") is not True or not isinstance(cfg.get("insecure"), list):
        rows["Effective Configuration"] = (UNKNOWN, "effective configuration (Include/Match/user) not resolved")
    elif cfg["insecure"]:
        rows["Effective Configuration"] = (FAIL, "insecure setting via effective config: %s" % ",".join(map(str, cfg["insecure"])))
    else:
        rows["Effective Configuration"] = (PASS, "effective configuration resolved and clean")
    sw = ev.get("software")
    if not isinstance(sw, dict):
        rows["Software Security"] = (UNKNOWN, "software evidence missing")
    elif sw.get("running_matches_verified") is False:
        rows["Software Security"] = (FAIL, "running process does not match the verified binary")
    elif sw.get("version_ok") is False:
        rows["Software Security"] = (FAIL, "known vulnerabilities not patched (checked with backports)")
    elif sw.get("version_ok") is True and sw.get("running_matches_verified") is True:
        rows["Software Security"] = (PASS, "patched (backports considered) and running binary matches")
    else:
        rows["Software Security"] = (UNKNOWN, "patch status or running binary not verified")
    rows["Deployment Transport"] = eval_transport(ev.get("deployment"), db, today, ev, "deployment", ledger)
    rows["Backup Transport"] = eval_transport(ev.get("backup"), db, today, ev, "backup", ledger)
    rec, last = ev.get("recovery"), ev.get("closing_last_access")
    if last is True and rec is not True:
        rows["Recovery Access"] = (BLOCKED, "closing the last working access without a verified independent recovery path")
    elif rec is True and isinstance(last, bool):
        rows["Recovery Access"] = (PASS, "independent recovery confirmed by a user attestation")
    else:
        rows["Recovery Access"] = (UNKNOWN, "independent recovery not verified (or closing_last_access unknown)")
    excs = ev.get("exceptions") or []
    if not excs:
        rows["Approved Exceptions"] = (NA, "no exceptions requested")
    else:
        sts = []
        for e in excs:
            sc = (e.get("scope") or {}) if isinstance(e, dict) else {}
            sts.append(validate_exception(e, e.get("algorithm") if isinstance(e, dict) else None, sc.get("server"), sc.get("environment"),
                                          sc.get("connection"), today, db, ledger) if isinstance(e, dict) else (FAIL, ["invalid exception"]))
        worst = next((s for s in (FAIL, BLOCKED) if any(x[0] == s for x in sts)), EXC)
        rows["Approved Exceptions"] = (worst, "; ".join(w for _, ws in sts for w in ws))
    # sources: missing, malformed, FUTURE-dated or stale research cannot yield a positive result
    chk, bad_src = ev.get("sources_checked"), None
    try:
        age = (today - parse_day(chk)).days
        if age < 0:
            bad_src = "sources_checked is in the future (%s)" % chk
        elif age > db["policy"]["max_source_age_days"]:
            bad_src = "official sources not (re)checked within %d days" % db["policy"]["max_source_age_days"]
    except (TypeError, ValueError):
        bad_src = "sources_checked missing or invalid"
    out = [(n, rows[n][1], "fresh sources" if not bad_src else "sources stale/missing", rows[n][0]) for n in ROWS]
    sec, op = overall(out)
    notes = []
    if bad_src and sec in (PASS, EXC):
        sec, op = UNKNOWN, "BLOCKED_FOR_NEW_OPERATIONS"
        notes.append(bad_src + " and no local proof replaces them")
    if not trusted and sec in (PASS, EXC):
        sec, op = UNKNOWN, "BLOCKED_FOR_NEW_OPERATIONS"
        notes.append("UNVERIFIED_INPUT: evidence was not assembled from the verified evidence store; hand-written JSON cannot produce PASS")
    return {"matrix": out, "security_status": sec, "operational_status": op, "note": "; ".join(notes) or None, "trusted": bool(trusted)}


def _invalid(errs):
    out = [(n, "invalid input: %s" % "; ".join(errs[:2]), "schema", UNKNOWN) for n in ROWS]
    return {"matrix": out, "security_status": UNKNOWN, "operational_status": "BLOCKED_FOR_NEW_OPERATIONS",
            "note": "INVALID_INPUT: " + "; ".join(errs[:10]), "trusted": False, "invalid": True}


def research_needed(claim_date, today=None, db=None):
    """A stored 'unsupported/not available' claim older than the allowed age is a prompt to research, never a reason to refuse."""
    db = db or load_db()
    today = parse_day(today) if today else datetime.date.today()
    return "RESEARCH_REQUIRED" if (today - parse_day(claim_date)).days > db["policy"]["max_source_age_days"] else "FRESH"


def exit_code(res):
    return 5 if res.get("invalid") else EXIT.get(res["security_status"], 3)


def render(res, enforcement=None):
    lines = ["| Check | Result | Evidence | Status |", "|---|---|---|---|"]
    for n, r, e, s in res["matrix"]:
        lines.append("| %s | %s | %s | %s |" % (n, str(r).replace("|", "/"), e, s))
    lines += ["", "Security status: %s" % res["security_status"], "Operational status: %s" % res["operational_status"],
              "Evidence provenance: %s" % ("verified store" if res.get("trusted") else "UNVERIFIED"),
              "Enforcement level: %s" % (enforcement or "ADVISORY")]       # derived by enforcement_status.py, never supplied by the agent
    if res["note"]:
        lines.append("Note: " + res["note"])
    return "\n".join(lines) + "\n"


def _enforcement_level():
    """Derived by inspection (enforcement_status.py); the agent cannot pass a level in."""
    try:
        import enforcement_status
        return enforcement_status.detect()["level"]
    except Exception:       # noqa: BLE001 - never let reporting break the audit; unknown means ADVISORY
        return "ADVISORY"


def main(argv):
    if len(argv) >= 3 and argv[0] == "classify":
        db = load_db()
        role = argv[1]
        for n in argv[2:]:
            if role in ("cipher", "mac"):
                s = sym_status(n, role, db)[0]
            elif role in ("kex", "host_sig", "user_sig", "ca_sig"):
                s = {True: "PQ-safe", False: "not PQ-safe", None: "UNKNOWN/WRONG-ROLE"}[pq_safe(n, db, role)]
            else:
                print("unknown role"); return 5
            print("%s as %s: %s" % (n, role, s))
        return 0
    today = argv[argv.index("--today") + 1] if "--today" in argv else None
    if len(argv) >= 2 and argv[0] == "evaluate":
        try:
            with open(argv[1]) as f:
                ev = json.load(f)
        except (OSError, ValueError) as ex:
            print("INVALID_INPUT: %s" % ex); return 5
        res = evaluate(ev, today, trusted=False)
        sys.stdout.write(render(res, _enforcement_level())); return exit_code(res)
    if argv and argv[0] == "evaluate-store":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import evidence
        store = argv[argv.index("--store") + 1] if "--store" in argv else ".ssh-security"
        server = argv[argv.index("--server") + 1] if "--server" in argv else None
        if not server:
            print("--server required"); return 5
        ev, trusted, ledger = evidence.assemble(store, server, today)
        res = evaluate(ev, today, trusted=trusted, ledger=ledger)
        sys.stdout.write(render(res, _enforcement_level())); return exit_code(res)
    print(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
