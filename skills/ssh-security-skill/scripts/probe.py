#!/usr/bin/env python3
"""Read-only SSH facts collector (stdlib only). Every command is shown first and gated.

  probe.py plan  [client|server]   print the exact commands that WOULD run (no execution)
  probe.py client                  facts about this machine's OpenSSH client + OS
  probe.py server                  run ON the server: effective sshd config (allowlist-filtered),
                                   package versions, service state. Needs root for `sshd -T`
                                   (run with sudo; this script never escalates by itself).

Output is limited to allowlisted facts. Nothing is written to disk. Raw output of
sshd -T is passed through output_filter before anything is printed.
"""
import os
import re
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import output_filter  # noqa: E402
import safety_gate  # noqa: E402

CLIENT_CMDS = ["ssh -V", "ssh -Q kex", "ssh -Q key", "ssh -Q sig", "ssh -Q cipher", "ssh -Q mac"]
SERVER_CMDS = ["ssh -V", "sshd -T", "sshd -t", "systemctl is-active sshd", "systemctl is-active ssh",
               "dpkg-query -W openssh-server", "rpm -q openssh-server", "pacman -Q openssh"]
OS_KEYS = ("ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME")


def run(cmd):
    r = safety_gate.classify(cmd)
    if not r.verdict == "read_only":
        return None, "SKIPPED (gate: %s)" % r.verdict
    try:
        p = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "unavailable (%s)" % type(e).__name__
    return p, None


def os_facts():
    out = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k in OS_KEYS:
                    out[k] = v.strip('"')
    except OSError:
        out["os"] = "unreadable (non-Linux or restricted)"
    return out


def section(title):
    print("\n## " + title)


def client():
    print("# SSH client facts")
    section("OS (allowlisted fields)")
    for k, v in os_facts().items():
        print("%s=%s" % (k, v))
    for cmd in CLIENT_CMDS:
        section(cmd)
        p, err = run(cmd)
        if err:
            print(err); continue
        text = (p.stdout + p.stderr).strip()
        if cmd == "ssh -V":
            print(re.sub(r"[^A-Za-z0-9_.,+ -]", "", text)[:200])
        else:
            print(", ".join(text.split()))


def server():
    print("# SSH server facts (run on the server)")
    section("OS (allowlisted fields)")
    for k, v in os_facts().items():
        print("%s=%s" % (k, v))
    for cmd in SERVER_CMDS:
        section(cmd)
        p, err = run(cmd)
        if err:
            print(err); continue
        if cmd == "sshd -T":
            if p.returncode != 0:
                print("sshd -T failed (usually needs root): exit %d" % p.returncode); continue
            try:
                sys.stdout.write(output_filter.run(p.stdout))
            except output_filter.Unsafe as e:
                print("BLOCKED: %s" % e)
        elif cmd == "sshd -t":
            print("config valid" if p.returncode == 0 else "config INVALID (details withheld)")
        else:
            print(re.sub(r"[^A-Za-z0-9_.,:+~ -]", "", (p.stdout + p.stderr).strip())[:200] or "(no output)")


def main():
    a = sys.argv[1:]
    if not a or a[0] not in ("plan", "client", "server"):
        sys.exit(__doc__)
    if a[0] == "plan":
        which = a[1] if len(a) > 1 else "client"
        for c in (CLIENT_CMDS if which == "client" else SERVER_CMDS):
            print("%-34s %s" % (c, safety_gate.classify(c).verdict))
        return
    client() if a[0] == "client" else server()


if __name__ == "__main__":
    main()
