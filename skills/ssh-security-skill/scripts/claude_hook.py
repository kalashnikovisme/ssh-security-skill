#!/usr/bin/env python3
"""OPTIONAL Claude Code PreToolUse hook that enforces the secret rules in code (stdlib only).

It is NOT installed automatically and this skill never edits your settings. Add it yourself
(see docs/ENFORCEMENT.md). Behaviour:

  Bash tool             forbidden command  -> deny (cannot be approved)
                        needs approval     -> ask  (Claude Code prompts you; nothing is auto-allowed)
                        read-only          -> no opinion (normal permission flow continues)
  Read/Grep/Glob/Edit/Write on a secret-bearing path -> deny

Input: the hook JSON on stdin. Output: a JSON permission decision on stdout. Fails CLOSED
(deny) if its input cannot be parsed. No network, no logging of commands.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safety_gate  # noqa: E402


def decision(kind, reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": kind,
                                             "permissionDecisionReason": "ssh-security-skill: " + reason}}))


def main():
    try:
        ev = json.load(sys.stdin)
        tool = ev.get("tool_name", "")
        inp = ev.get("tool_input", {}) or {}
    except Exception:
        decision("deny", "could not parse hook input; failing closed")
        return
    if tool == "Bash":
        r = safety_gate.classify(inp.get("command", ""))
        if r.verdict == "forbidden":
            decision("deny", "; ".join(r.reasons))
        elif r.verdict == "needs_approval":
            decision("ask", "; ".join(r.reasons))
    elif tool in ("Read", "Edit", "Write", "NotebookEdit", "MultiEdit", "Grep", "Glob"):
        for key in ("file_path", "path", "notebook_path", "pattern"):
            v = inp.get(key)
            if v and safety_gate.classify_path(v).verdict == "forbidden":
                decision("deny", "secret-bearing path (%s)" % key)
                return


if __name__ == "__main__":
    main()
