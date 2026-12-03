#!/usr/bin/env python3
"""Anonymous summary of sshd authentication log lines (stdlib only).

Used to see WHICH KINDS of clients reached the new test sshd, without showing the model any
user names, source IPs, ports or key fingerprints:

    journalctl -u ssh-new --no-pager | python3 scripts/connections_summary.py
    sudo cat /var/log/auth.log | ...   (only through this filter)

Prints counts per method, pseudonymized users (U1, U2, ...; stable within one run), number of
distinct sources (not their addresses), and failure counts. Raw log text is never printed.
"""
import re
import sys

ACC = re.compile(r"Accepted (publickey|password|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic|gssapi-keyex) for (?:invalid user )?(\S+) from (\S+) port \d+")
FAIL = re.compile(r"Failed (publickey|password|keyboard-interactive(?:/pam)?|none) for (?:invalid user )?(\S+) from (\S+) port \d+")
NOMATCH = re.compile(r"no matching (key exchange method|host key type|cipher|MAC) found")


def summarize(text):
    users, sources = {}, set()
    acc, fail, mism = {}, {}, {}
    per_user = {}
    for line in text.splitlines():
        m = ACC.search(line)
        if m:
            u = users.setdefault(m.group(2), "U%d" % (len(users) + 1))
            acc[m.group(1)] = acc.get(m.group(1), 0) + 1
            per_user[u] = per_user.get(u, 0) + 1
            sources.add(m.group(3))
            continue
        m = FAIL.search(line)
        if m:
            fail[m.group(1)] = fail.get(m.group(1), 0) + 1
            sources.add(m.group(3))
            continue
        m = NOMATCH.search(line)
        if m:
            mism[m.group(1)] = mism.get(m.group(1), 0) + 1
    return {"accepted_by_method": acc, "accepted_per_pseudonymous_user": per_user, "distinct_sources": len(sources),
            "failed_by_method": fail, "algorithm_mismatches": mism}


def render(r):
    lines = ["accepted logins by method: %s" % (r["accepted_by_method"] or "none"),
             "accepted per user (pseudonyms): %s" % (r["accepted_per_pseudonymous_user"] or "none"),
             "distinct sources seen: %d (addresses not shown)" % r["distinct_sources"],
             "failed attempts by method: %s" % (r["failed_by_method"] or "none"),
             "algorithm mismatches (client too old for the policy): %s" % (r["algorithm_mismatches"] or "none")]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(summarize(sys.stdin.read())))
