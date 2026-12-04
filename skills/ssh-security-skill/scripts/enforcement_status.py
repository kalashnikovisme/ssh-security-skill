#!/usr/bin/env python3
"""Which enforcement level is REALLY in effect right now (stdlib only, read-only, never changes settings).

  ADVISORY              nothing enforces the skill's rules in code; the agent is asked to follow them.
  HOOK_ENFORCED         a PreToolUse hook running claude_hook.py with the workflow gate configured was found. The agent can still bypass
                        it with tools the hook does not match, by editing user-level settings, or by running outside the agent.
                        Reported as "(managed)" only if the setting comes from a root-owned managed-settings file.
  ISOLATED_ENFORCEMENT  the enforcer daemon runs as ANOTHER OS user, its code is root-owned, this process cannot read its store, and
                        the daemon itself answers `status` with mode ISOLATED_ENFORCEMENT. Anything less is not reported as isolated.

Cryptographic status (policy engine) and enforcement level are DIFFERENT things and are always reported separately.
The level is derived here by inspection; it is never taken from an argument, an environment variable or the agent's text.

  enforcement_status.py [--enforcer-dir /opt/ssh-security-enforcer] [--socket PATH] [--json]
"""
import argparse
import json
import os
import stat
import subprocess
import sys

CLAUDE_FILES = ("~/.claude/settings.json", "./.claude/settings.json", "./.claude/settings.local.json")
MANAGED = ("/etc/claude-code/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.json")


def _hooks_in(path):
    try:
        with open(os.path.expanduser(path)) as f:
            s = json.load(f)
    except (OSError, ValueError):
        return None
    txt = json.dumps(s.get("hooks", {}))
    env = s.get("env", {}) or {}
    return {"hook": "claude_hook.py" in txt, "gate": all(k in env for k in ("SSH_SECURITY_STORE", "SSH_SECURITY_STATE", "SSH_SECURITY_SERVER"))}


def _root_owned(path):
    try:
        st = os.stat(path)
    except OSError:
        return False
    return st.st_uid == 0 and not (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def detect(enforcer_dir="/opt/ssh-security-enforcer", socket_path="/run/ssh-security/agent/enforcer.sock"):
    out = {"level": "ADVISORY", "evidence": [], "limits": []}
    # ---- isolated?
    client = os.path.join(enforcer_dir, "client.py")
    iso = []
    if os.path.exists(client):
        iso.append(("code is root-owned and not writable by others", _root_owned(client) and _root_owned(os.path.join(enforcer_dir, "enforcerd.py"))))
        try:
            sst = os.stat(socket_path)
            iso.append(("socket owned by another OS user", sst.st_uid != os.getuid()))
        except OSError:
            iso.append(("enforcer socket present", False))
        store_dir = "/var/lib/ssh-security"
        iso.append(("this process cannot read the enforcer's store", os.path.exists(store_dir) and not os.access(store_dir, os.R_OK | os.X_OK)))
        mode = None
        if all(ok for _, ok in iso):
            try:
                p = subprocess.run([sys.executable, client, "--socket", socket_path, "status"], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
                mode = json.loads(p.stdout).get("mode")
            except (OSError, ValueError, subprocess.TimeoutExpired):
                mode = None
        iso.append(("daemon answers status with mode ISOLATED_ENFORCEMENT", mode == "ISOLATED_ENFORCEMENT"))
        out["evidence"] += ["%s: %s" % (n, "yes" if ok else "NO") for n, ok in iso]
        if all(ok for _, ok in iso):
            out["level"] = "ISOLATED_ENFORCEMENT"
            out["limits"] += ["the boundary holds against this OS user only; root, the kernel, the human's own account and anything outside this machine are outside it"]
            return out
    # ---- hook?
    found = []
    for f in MANAGED + CLAUDE_FILES:
        h = _hooks_in(f)
        if h and h["hook"] and h["gate"]:
            found.append((f, f in MANAGED and _root_owned(f)))
    if found:
        managed = any(m for _, m in found)
        out["level"] = "HOOK_ENFORCED"
        out["evidence"] += ["hook + gate configured in %s" % ("a root-owned managed settings file" if managed else "user-editable settings")]
        out["limits"] += ["a hook only sees tool calls the agent makes through its harness; same-user processes can edit the ledger key",
                          "managed" if managed else "settings are user-editable: the agent or a script can switch the hook off"]
        if managed:
            out["level"] = "HOOK_ENFORCED"
            out["evidence"].append("(managed)")
        return out
    out["evidence"].append("no isolated enforcer and no hook with the workflow gate found")
    out["limits"].append("rules are followed by the agent's choice only")
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--enforcer-dir", default="/opt/ssh-security-enforcer")
    ap.add_argument("--socket", default="/run/ssh-security/agent/enforcer.sock")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    r = detect(a.enforcer_dir, a.socket)
    if a.json:
        print(json.dumps(r, indent=1))
    else:
        print("Enforcement level: %s" % r["level"])
        for e in r["evidence"]:
            print("  - " + e)
        for l in r["limits"]:
            print("  limit: " + l)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
