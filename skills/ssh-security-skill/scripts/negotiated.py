#!/usr/bin/env python3
"""Report the algorithms ACTUALLY negotiated in one SSH connection (stdlib only).

Supported != used. This runs the user's own OpenSSH client with -v, keeps the raw
debug stream in memory only, and prints a strict ALLOWLIST of facts:

  kex, host key type, cipher, MAC, auth method, remote software version, outcome.

Never printed or stored: fingerprints, key blobs, key file names, IPs, user names,
host names. The SSH client itself uses any keys/agent; this script and the AI
agent never see key material. Use --ssh-config to point at a config file.

  negotiated.py --dest <alias-or-user@host> [--ssh-config FILE] [--timeout 10]
                [--ssh-option KEY=VALUE ...]   (only a safe subset of -o keys)
  negotiated.py --parse < saved_debug.txt      (parse text from stdin; for tests)
"""
import argparse
import re
import subprocess
import sys

TOKEN = r"[A-Za-z0-9@._+,\-]{1,160}"

PATTERNS = [
    ("kex", re.compile(r"kex: algorithm: (%s)\s*$" % TOKEN)),
    ("host_key_algorithm", re.compile(r"kex: host key algorithm: (%s)\s*$" % TOKEN)),
    ("cipher_s2c", re.compile(r"kex: server->client cipher: (%s)(?: MAC: (%s))?(?: compression: (%s))?\s*$" % (TOKEN, TOKEN, TOKEN))),
    ("cipher_c2s", re.compile(r"kex: client->server cipher: (%s)(?: MAC: (%s))?(?: compression: (%s))?\s*$" % (TOKEN, TOKEN, TOKEN))),
    ("auth_method", re.compile(r"Authentication succeeded \((publickey|password|keyboard-interactive|hostbased|gssapi-with-mic|gssapi-keyex|none)\)")),
    ("auth_method", re.compile(r"Authenticated to \S+ \([^)]*\)(?::\d+)? using \"(publickey|password|keyboard-interactive|hostbased|gssapi-with-mic|gssapi-keyex|none)\"")),
    ("remote_software", re.compile(r"remote software version ([A-Za-z0-9_.+~\-]{1,64}(?: [A-Za-z0-9_.+~\-]{1,64})?)\s*$")),
    ("server_host_key_type", re.compile(r"Server host key: ((?:sk-)?(?:ssh|ecdsa)-[A-Za-z0-9@.\-]+) ")),
]

OPTION_ALLOW = {"batchmode", "connecttimeout", "port", "kexalgorithms", "ciphers", "macs",
                "hostkeyalgorithms", "pubkeyacceptedalgorithms", "preferredauthentications",
                "pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
                "identitiesonly", "proxyjump", "addressfamily"}
DEST = re.compile(r"[A-Za-z0-9._@\-]{1,128}")


def parse(text):
    out = {}
    for line in text.splitlines():
        for name, rx in PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            if name.startswith("cipher_"):
                out[name] = {"cipher": m.group(1), "mac": m.group(2), "compression": m.group(3)}
            elif name not in out:
                out[name] = m.group(1)
    low = text.lower()
    if "authentication succeeded" in low or "authenticated to" in low:
        out["outcome"] = "authenticated"
    elif "host key verification failed" in low or "remote host identification has changed" in low:
        out["outcome"] = "host_key_failed"
    elif "permission denied" in low:
        out["outcome"] = "auth_denied"
    elif "no matching" in low and "found" in low:
        out["outcome"] = "no_algorithm_overlap"
    elif "timed out" in low or "connection refused" in low or "could not resolve" in low:
        out["outcome"] = "unreachable"
    else:
        out["outcome"] = "unknown"
    m = re.search(r"no matching (key exchange method|host key type|cipher|MAC) found", text)
    if m:
        out["mismatch_category"] = m.group(1)
    return out


def render(facts):
    lines = []
    for k in ("outcome", "mismatch_category", "remote_software", "kex", "server_host_key_type", "host_key_algorithm", "auth_method"):
        if k in facts:
            lines.append("%s: %s" % (k, facts[k]))
    for k in ("cipher_c2s", "cipher_s2c"):
        if k in facts:
            v = facts[k]
            lines.append("%s: cipher=%s mac=%s" % (k, v["cipher"], v["mac"] or "(aead)"))
    return "\n".join(lines) + "\n"


def run(dest, ssh_config=None, timeout=10, options=()):
    if not DEST.fullmatch(dest) or dest.startswith("-"):
        raise SystemExit("refusing destination with unexpected characters")
    cmd = ["ssh", "-v", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % int(timeout),
           "-o", "StrictHostKeyChecking=yes"]
    if ssh_config:
        cmd += ["-F", ssh_config]
    for opt in options:
        key, _, val = opt.partition("=")
        if key.lower() not in OPTION_ALLOW or not re.fullmatch(r"[A-Za-z0-9@._+,\-:]{1,300}", val):
            raise SystemExit("ssh option not allowed: %s" % key)
        cmd += ["-o", opt]
    cmd += ["--", dest, "true"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 20, stdin=subprocess.DEVNULL)
    facts = parse(p.stderr + "\n" + p.stdout)  # raw text stays in memory only
    facts["ssh_exit_status"] = p.returncode
    return facts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest")
    ap.add_argument("--ssh-config")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--ssh-option", action="append", default=[])
    ap.add_argument("--parse", action="store_true")
    a = ap.parse_args()
    if a.parse:
        facts = parse(sys.stdin.read())
    elif a.dest:
        facts = run(a.dest, a.ssh_config, a.timeout, a.ssh_option)
    else:
        ap.error("--dest or --parse required")
    sys.stdout.write(render(facts))
    if "ssh_exit_status" in facts:
        print("ssh_exit_status: %s" % facts["ssh_exit_status"])


if __name__ == "__main__":
    main()
