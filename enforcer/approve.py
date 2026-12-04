#!/usr/bin/env python3
"""Human-side approval client. Run it as the human OS user, in YOUR terminal (never through the agent).

It shows what the enforcer has on record (the operation text and its computed effects come from the enforcer, not from the agent),
then asks for the 6-digit code of your authenticator app. The code is the proof of a human: the agent never sees the TOTP secret.

  approve.py --socket PATH list
  approve.py --socket PATH operation REQUEST_ID [--days 1]
  approve.py --socket PATH gate --server S --name independent_access_verified
  approve.py --socket PATH bind-node --server S
  approve.py --socket PATH attest --server S --name environment --value production
  approve.py --socket PATH exception --file EXC.json [--public-exposure]
"""
import argparse
import getpass
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client import call  # noqa: E402


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("cmd")
    ap.add_argument("arg", nargs="?")
    for k in ("server", "name", "value", "file", "days", "code"):
        ap.add_argument("--" + k)
    ap.add_argument("--public-exposure", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        r = call(a.socket, {"op": "pending"})
        print(json.dumps(r, indent=1)); return 0 if r.get("ok") else 1
    if a.cmd == "operation":
        r = call(a.socket, {"op": "pending"})
        p = r.get("pending", {}).get(a.arg)
        if not p:
            print("no such pending request"); return 1
        print("OPERATION TO APPROVE:\n%s" % json.dumps(p, indent=1))
        req = {"op": "approve_operation", "request_id": a.arg, "days": int(a.days or 1)}
    elif a.cmd == "gate":
        req = {"op": "grant_gate", "server": a.server, "name": a.name}
    elif a.cmd == "bind-node":
        req = {"op": "bind_node", "server": a.server}
    elif a.cmd == "attest":
        req = {"op": "attest", "server": a.server, "name": a.name, "value": a.value}
    elif a.cmd == "exception":
        req = {"op": "grant_exception", "exception": json.load(open(a.file)), "public_exposure": a.public_exposure}
        print("EXCEPTION TO APPROVE:\n%s" % json.dumps(req["exception"], indent=1))
    else:
        ap.error("unknown command")
    code = a.code or getpass.getpass("Authenticator code: ")      # --code exists for the automated test only
    req["code"] = code
    r = call(a.socket, req)
    print(json.dumps(r, indent=1))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
