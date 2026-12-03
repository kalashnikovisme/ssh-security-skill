#!/usr/bin/env python3
"""Ask the INSTALLED Ruby Net::SSH which algorithms it implements (optional; needs Ruby).

Net::SSH is its own SSH implementation: upgrading system OpenSSH does not change what
Kamal / SSHKit / Capistrano can negotiate. This prints the library's own tables. The Ruby
snippet is fixed, short and printed below - it only reads constants.
"""
import json
import subprocess
import sys

SNIPPET = (
    "require 'json'; require 'net/ssh'; "
    "a = Net::SSH::Transport::Algorithms::ALGORITHMS; "
    "puts JSON.generate({version: Net::SSH::Version::CURRENT.to_s, kex: a[:kex], host_key: a[:host_key], "
    "encryption: a[:encryption], hmac: a[:hmac]})"
)


def main():
    if "--show-snippet" in sys.argv:
        print("ruby -e %r" % SNIPPET); return
    try:
        p = subprocess.run(["ruby", "-e", SNIPPET], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        print("ruby not installed: cannot introspect Net::SSH; mark this integration NOT TESTED"); sys.exit(2)
    if p.returncode != 0:
        print("net-ssh not loadable here (is the gem installed in this bundle?): mark NOT TESTED"); sys.exit(2)
    d = json.loads(p.stdout)
    print("net-ssh %s" % d["version"])
    for k in ("kex", "host_key", "encryption", "hmac"):
        print("%s: %s" % (k, ",".join(d[k])))
    pq = [x for x in d["kex"] if "mlkem" in x or "sntrup" in x]
    print("post-quantum kex supported: %s" % (",".join(pq) if pq else "NONE"))


if __name__ == "__main__":
    main()
