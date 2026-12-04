#!/usr/bin/env python3
"""Agent-side client for the enforcer: sends ONE typed request, prints the JSON answer. No secrets, no shell.

  client.py --socket PATH status
  client.py --socket PATH plan-set --server S --hash H
  client.py --socket PATH collect --server S --what listeners|software|sshd|client|measures [--sshd-config F] [--dest D --ssh-config F]
  client.py --socket PATH propose --server S --stage upgrade --command 'pacman -S openssh' [--service sshd --instance cfg:xxxx]
  client.py --socket PATH gate|execute --request-id ID
"""
import argparse
import json
import socket
import sys


def call(path, req, timeout=130):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(path)
    s.sendall((json.dumps(req) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        c = s.recv(65536)
        if not c:
            break
        data += c
    return json.loads(data.decode())


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("cmd")
    for k in ("server", "hash", "what", "sshd-config", "dest", "ssh-config", "stage", "command", "service", "instance", "request-id"):
        ap.add_argument("--" + k)
    a = ap.parse_args(argv)
    op = {"plan-set": "plan_set"}.get(a.cmd, a.cmd)
    req = {"op": op, "server": a.server, "hash": a.hash, "what": a.what, "sshd_config": a.sshd_config, "dest": a.dest, "ssh_config": a.ssh_config,
           "stage": a.stage, "command": a.command, "service": a.service, "instance": a.instance, "request_id": a.request_id}
    r = call(a.socket, {k: v for k, v in req.items() if v is not None})
    print(json.dumps(r, indent=1))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
