#!/usr/bin/env python3
"""Per-claim source status for SSH implementations and guidance (stdlib only, no network).

Every claim in data/implementations.json carries its OWN source URL, quote and checked_on date. There is no global "sources checked"
date. A claim is usable only if it has a source, is not `unknown`, and is not older than policy.max_source_age_days.

  SUPPORTED      stable support stated by the cited source, source fresh
  EXPERIMENTAL   experimental / draft / not default per the cited source, fresh
  NOT_SUPPORTED  the cited source says it is not supported, fresh
  UNKNOWN        no source, or the source does not say: NEVER read as "no" and never PASS
  STALE          has a source but older than the limit: re-verify before relying on it

  sources.py show [--component NAME] [--today YYYY-MM-DD]
  sources.py claim COMPONENT CLAIM [--today D]       (CLAIM: pq_kex pq_host_auth pq_user_auth pq_ca_sig certificates)
"""
import argparse
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import policy_engine as pe  # noqa: E402

MAP = {"supported-stable": "SUPPORTED", "experimental-or-draft": "EXPERIMENTAL", "not-supported-per-source": "NOT_SUPPORTED"}


def load(path=None):
    with open(path or os.path.join(HERE, "..", "data", "implementations.json")) as f:
        return json.load(f)


def claim_state(c, today=None, max_age=None):
    if not isinstance(c, dict) or not c.get("source") or not c.get("checked_on"):
        return "UNKNOWN"
    st = MAP.get(c.get("status"))
    if st is None:
        return "UNKNOWN"
    max_age = max_age if max_age is not None else pe.load_db()["policy"].get("max_source_age_days", 7)
    try:
        age = (pe.parse_day(today) if today else datetime.date.today()) - pe.parse_day(c["checked_on"])
    except (TypeError, ValueError):
        return "UNKNOWN"
    if age.days < 0 or age.days > max_age:
        return "STALE"
    return st


def state(component, claim, today=None, data=None):
    data = data or load()
    for c in data["components"]:
        if c["component"].lower().startswith(component.lower()):
            return claim_state(c["claims"].get(claim), today)
    return "UNKNOWN"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["show", "claim"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--component")
    ap.add_argument("--today")
    a = ap.parse_args(argv)
    d = load()
    if a.cmd == "claim":
        print(state(a.args[0], a.args[1], a.today, d)); return 0
    for c in d["components"]:
        if a.component and not c["component"].lower().startswith(a.component.lower()):
            continue
        print("%s (%s, released %s)" % (c["component"], c["latest_version"], c["released"]))
        for k, v in c["claims"].items():
            print("   %-13s %-13s checked %s  %s" % (k, claim_state(v, a.today), v.get("checked_on") or "-", v.get("source") or "no source"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
