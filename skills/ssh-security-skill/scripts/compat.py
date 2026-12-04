#!/usr/bin/env python3
"""Compatibility reasoning for SSH algorithm policies (stdlib only).

Key ideas the skill depends on:
  * "supported by both" is NOT "negotiated": negotiation picks the FIRST client
    preference that the server also offers.
  * A server that still offers a classical alternative has a FALLBACK; a PQ-capable
    client will use PQ, an older library (e.g. Net::SSH without ML-KEM) silently
    falls back. Old libraries are not "broken", they are the fallback consumers.
  * Unknown or experimental algorithms are never reported as stable.

CLI:
  compat.py classify NAME [NAME ...]
  compat.py check --server-kex a,b --client NAME=kex:a,b[;hostkey:..] [--client ...] [--require-pq]
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "algorithms.json")


def load_db(path=DATA):
    with open(path) as f:
        return json.load(f)


def classify(name, db=None):
    db = db or load_db()
    return db["algorithms"].get(name, {"class": db["unknown_class"], "pq": "unknown", "category": "unknown", "note": "not in database; verify against official sources"})


def is_stable(name, db=None):
    db = db or load_db()
    return classify(name, db)["class"] in db["stable_classes"]


def is_pq(name, db=None):
    return classify(name, db).get("pq") in ("hybrid", "pure")


def negotiate(client_prefs, server_offers):
    """OpenSSH rule: the first client preference that the server also offers."""
    offered = set(server_offers)
    for alg in client_prefs:
        if alg in offered:
            return alg
    return None


def check(server_kex, clients, require_pq=False, db=None):
    """clients: {name: [kex prefs in order]}. Returns per-client findings + server-level findings."""
    db = db or load_db()
    findings = {"server": [], "clients": {}}
    pq_offered = [a for a in server_kex if is_pq(a, db)]
    classical_offered = [a for a in server_kex if not is_pq(a, db)]
    if not pq_offered:
        findings["server"].append(("WARNING", "server offers no post-quantum hybrid KEX"))
    if pq_offered and classical_offered:
        findings["server"].append(("WARNING", "classical KEX still offered: fallback exists, so a downgrade-capable path remains (%s)" % ",".join(classical_offered)))
    for a in server_kex:
        c = classify(a, db)
        if c["class"] in ("legacy", "broken-in-practice", "removed", "deprecated"):
            findings["server"].append(("FAIL", "%s is %s" % (a, c["class"])))
        if c["class"] in ("experimental", "unknown"):
            findings["server"].append(("WARNING", "%s is %s: not to be treated as stable" % (a, c["class"])))
    for name, prefs in clients.items():
        chosen = negotiate(prefs, server_kex)
        common = [a for a in prefs if a in server_kex]
        item = {"common": common, "would_negotiate": chosen, "status": "PASS", "notes": []}
        if chosen is None:
            item["status"] = "FAIL"
            item["notes"].append("no common KEX: connection fails (no matching key exchange method)")
        else:
            if require_pq and not is_pq(chosen, db):
                item["status"] = "FAIL" if not any(is_pq(a, db) for a in server_kex) or not any(is_pq(a, db) for a in prefs) else "WARNING"
                item["notes"].append("negotiates classical KEX %s although PQ is required" % chosen)
            if not any(is_pq(a, db) for a in prefs):
                item["notes"].append("client does not support any PQ KEX: stays on classical while server keeps classical fallback")
                if item["status"] == "PASS" and require_pq:
                    item["status"] = "FAIL"
            if not is_stable(chosen, db):
                item["notes"].append("negotiated algorithm %s is %s" % (chosen, classify(chosen, db)["class"]))
                if item["status"] == "PASS":
                    item["status"] = "WARNING"
        findings["clients"][name] = item
    return findings


def quantum_vulnerable(name, db=None):
    db = db or load_db()
    c = db["algorithms"].get(name)
    return bool(c and c.get("quantum_vulnerable"))


def policy_check(kex, hostkeys=(), userkeys=(), db=None):
    """Owner policy 'quantum-strict': Ed25519, RSA, ECDSA and classical key exchange (X25519, ECDH, DH)
    are NOT counted as protection against a quantum adversary. Treated as BROKEN (owner policy), not acceptable
    as protection. A hybrid is judged by its post-quantum half only.
    Returns [(severity, status, message)]."""
    db = db or load_db()
    out = []
    pq = [a for a in kex if is_pq(a, db)]
    if not pq:
        out.append(("High", "FAIL", "no quantum-resistant key exchange offered: traffic recorded today can be decrypted later"))
    else:
        if any(not is_pq(a, db) for a in kex):
            out.append(("Medium", "WARNING", "classical key exchange still offered: peers that use it get no quantum protection (fallback)"))
        if not any(db["algorithms"].get(a, {}).get("nist_pq_primitive") for a in pq):
            out.append(("Medium", "WARNING", "the post-quantum half is not a NIST-standardized primitive; the classical half adds no quantum protection, so move to an ML-KEM hybrid as soon as the software supports it"))
    import policy_engine
    for label, algs, role in (("host authentication", hostkeys, "host_sig"), ("user authentication", userkeys, "user_sig")):
        for a in algs:
            st = policy_engine.pq_safe(a, db, role)
            if st is None:
                out.append(("Medium", "UNKNOWN", "%s: %s is unknown or not a signature algorithm, verify against official sources; no PASS without evidence" % (label, a)))
            elif st is False:
                out.append(("High", "FAIL", "BROKEN (owner policy): %s relies on classical signatures (%s). Replace with a verified post-quantum (hybrid) signature such as ssh-mldsa44-ed25519 if the installed OpenSSH supports it (check release notes), otherwise soft-migrate; compensating controls (network isolation, least privilege, monitoring) never make it PASS; an exception needs explicit user approval and isolation" % (label, a)))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify"); c.add_argument("names", nargs="+")
    q = sub.add_parser("policy")
    q.add_argument("--kex", required=True); q.add_argument("--hostkeys", default=""); q.add_argument("--userkeys", default="")
    k = sub.add_parser("check")
    k.add_argument("--server-kex", required=True)
    k.add_argument("--client", action="append", required=True, help="NAME=alg1,alg2 (KEX preference order)")
    k.add_argument("--require-pq", action="store_true")
    a = ap.parse_args()
    if a.cmd == "classify":
        for n in a.names:
            r = classify(n)
            print("%s: class=%s pq=%s - %s" % (n, r["class"], r["pq"], r["note"]))
        return
    if a.cmd == "policy":
        sp = lambda v: [x for x in v.split(",") if x]
        res = policy_check(sp(a.kex), sp(a.hostkeys), sp(a.userkeys))
        for sev, st, msg in res:
            print("%s [%s] %s" % (st, sev, msg))
        sys.exit(2 if any(st in ("FAIL", "UNKNOWN") for _, st, _ in res) else (1 if res else 0))
    clients = {}
    for spec in a.client:
        name, _, algs = spec.partition("=")
        clients[name] = [x for x in algs.split(",") if x]
    res = check([x for x in a.server_kex.split(",") if x], clients, a.require_pq)
    for st, msg in res["server"]:
        print("server %s: %s" % (st, msg))
    worst = 0
    for name, it in res["clients"].items():
        print("%s: %s negotiates=%s common=%s %s" % (name, it["status"], it["would_negotiate"], ",".join(it["common"]) or "-", "; ".join(it["notes"])))
        worst = max(worst, {"PASS": 0, "WARNING": 1, "FAIL": 2}[it["status"]])
    sys.exit(worst)


if __name__ == "__main__":
    main()
