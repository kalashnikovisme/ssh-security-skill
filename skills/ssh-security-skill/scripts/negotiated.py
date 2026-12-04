#!/usr/bin/env python3
"""Report the algorithms ACTUALLY negotiated and USED in one SSH connection (stdlib only).

Supported != used; offered != accepted != performed. This runs the user's own OpenSSH client with -vvv, keeps the raw
debug stream in memory only, and prints a strict ALLOWLIST of facts:

  kex, host key algorithm, ciphers and MACs of BOTH directions, every authentication stage with the signature
  algorithm that was actually PERFORMED (`sign_and_send_pubkey: signing using ...`), final result, certificate presence.

Trust rules (what keeps a hostile server from forging results):
  * only the client's stderr diagnostics are parsed; the remote command's stdout is IGNORED (MOTD/banner/stdout are untrusted)
  * every single-valued fact (kex, host key algorithm, cipher line) must appear EXACTLY ONCE: a server banner that imitates
    `debugN:` lines produces a duplicate -> the fact becomes conflicting -> UNKNOWN
  * ControlMaster=no and ControlPath=none are forced and the effective config is checked (`ssh -G`) so no earlier
    (possibly classical) connection is reused; ProxyJump/ProxyCommand hops are NOT individually proven -> reported as such
  * success needs ssh exit status 0 AND the client's own "Authenticated to" line exactly once
  * anything not provable stays None (-> UNKNOWN in the policy engine); nothing is guessed

Never printed or stored: fingerprints, key blobs, key file names, IPs, user names, host names.

  negotiated.py --dest <alias-or-user@host> [--ssh-config FILE] [--timeout 10] [--ssh-option KEY=VALUE ...]
  negotiated.py --parse < saved_stderr.txt      (parse client diagnostics from stdin; for tests)
"""
import argparse
import hashlib
import re
import subprocess
import sys

TOKEN = r"[A-Za-z0-9@._+,\-]{1,160}"
D = r"^debug[123]: "          # anchored: only whole lines that look like the client's own diagnostics
METHODS = r"(publickey|password|keyboard-interactive|hostbased|gssapi-with-mic|gssapi-keyex|none)"

SINGLE = {  # facts that exist exactly once per handshake
    "kex": re.compile(D + r"kex: algorithm: (%s)\s*$" % TOKEN),
    "host_key_algorithm": re.compile(D + r"kex: host key algorithm: (%s)\s*$" % TOKEN),
    "cipher_s2c": re.compile(D + r"kex: server->client cipher: (%s)(?: MAC: (%s|<implicit>))?(?: compression: %s)?\s*$" % (TOKEN, TOKEN, TOKEN)),
    "cipher_c2s": re.compile(D + r"kex: client->server cipher: (%s)(?: MAC: (%s|<implicit>))?(?: compression: %s)?\s*$" % (TOKEN, TOKEN, TOKEN)),
    "remote_software": re.compile(D + r"Remote protocol version [\d.]+, remote software version ([A-Za-z0-9_.+~\-]{1,64}(?: [A-Za-z0-9_.+~\-]{1,64})?)\s*$"),
    "server_host_cert": re.compile(r"^debug1: Server host certificate: (%s) " % TOKEN),
    "authenticated": re.compile(r"^Authenticated to \S+ \([^)]*\)(?::\d+)? using \"%s\"" % METHODS),
}
SIGN = re.compile(D + r"sign_and_send_pubkey: signing using (%s) " % TOKEN)
SIGN_KEY = re.compile(D + r"sign_and_send_pubkey: using \S+ with (%s) " % TOKEN)
PARTIAL = re.compile(r"^(?:debug1: )?Authenticated with partial success\.")
NEXT = re.compile(D + r"Next authentication method: %s" % METHODS)

OPTION_ALLOW = {"batchmode", "connecttimeout", "port", "kexalgorithms", "ciphers", "macs",
                "hostkeyalgorithms", "pubkeyacceptedalgorithms", "preferredauthentications",
                "pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
                "identitiesonly", "proxyjump", "addressfamily"}
DEST = re.compile(r"[A-Za-z0-9._@\-]{1,128}")


def parse(stderr_text):
    """Parse CLIENT diagnostics (stderr) only. Returns facts; conflicts are recorded in `conflicts`."""
    out, conflicts = {}, []
    counts = {}
    stages, cur = [], None
    final = None
    for line in stderr_text.splitlines():
        for name, rx in SINGLE.items():
            m = rx.match(line)
            if not m:
                continue
            counts[name] = counts.get(name, 0) + 1
            if counts[name] > 1:
                if name not in conflicts:
                    conflicts.append(name)
                continue
            if name.startswith("cipher_"):
                mac = m.group(2)
                out[name] = {"cipher": m.group(1), "mac": None if mac in (None, "<implicit>") else mac}
            elif name == "authenticated":
                final = m.group(1)
            else:
                out[name] = m.group(1)
        m = NEXT.match(line)
        if m:
            cur = {"method": m.group(1), "signature_performed": False, "sig_algorithm": None, "succeeded": False, "key_type": None}
            stages.append(cur)
            continue
        m = SIGN_KEY.match(line)
        if m and cur is not None:
            cur["key_type"] = m.group(1)
        m = SIGN.match(line)
        if m and cur is not None and cur["method"] == "publickey":
            if cur["signature_performed"]:  # a second signing inside one attempt: start a new attempt record
                cur = dict(cur, succeeded=False)
                stages.append(cur)
            cur["signature_performed"], cur["sig_algorithm"] = True, m.group(1)
        if PARTIAL.match(line) and cur is not None:
            cur["succeeded"] = True
    if final and stages and stages[-1]["method"] == final:
        stages[-1]["succeeded"] = True
    elif final:
        stages.append({"method": final, "signature_performed": False, "sig_algorithm": None, "succeeded": True, "key_type": None})
    for name in conflicts:           # a conflicting fact is discarded entirely: neither value can be trusted
        out.pop(name, None)
    out["auth_stages"] = stages
    out["auth_final_method"] = final
    out["conflicts"] = conflicts
    out["mux_reused"] = bool(re.search(r"^debug1: (?:mux_client_|auto-mux:|Control socket)", stderr_text, re.M))
    low = stderr_text.lower()
    if final and not conflicts:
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
    fp = re.search(r"^debug1: Server host certificate: \S+ (SHA256:[A-Za-z0-9+/]{43})", stderr_text, re.M)
    if fp and "server_host_cert" in out:      # only a digest of the public fingerprint is kept: it BINDS later CA evidence to this exact certificate
        out["server_host_cert_id"] = hashlib.sha256(fp.group(1).encode()).hexdigest()[:16]
    m = re.search(r"no matching (key exchange method|host key type|cipher|MAC) found", stderr_text)
    if m:
        out["mismatch_category"] = m.group(1)
    return out


def render(facts):
    lines = []
    for k in ("outcome", "mismatch_category", "remote_software", "kex", "host_key_algorithm", "server_host_cert", "auth_final_method",
              "mux_reused", "via_proxy", "client_config_checked", "untrusted_stdout_ignored"):
        if k in facts:
            lines.append("%s: %s" % (k, facts[k]))
    for k in ("cipher_c2s", "cipher_s2c"):
        if k in facts:
            lines.append("%s: cipher=%s mac=%s" % (k, facts[k]["cipher"], facts[k]["mac"] or "(aead)"))
    for i, s in enumerate(facts.get("auth_stages", [])):
        lines.append("auth_stage[%d]: method=%s key_type=%s signature_performed=%s sig_algorithm=%s succeeded=%s" % (
            i, s["method"], s.get("key_type"), s["signature_performed"], s["sig_algorithm"], s["succeeded"]))
    if facts.get("conflicts"):
        lines.append("conflicts: %s (duplicate diagnostics: possible injection -> UNKNOWN)" % ",".join(facts["conflicts"]))
    return "\n".join(lines) + "\n"


def effective_client_config(dest, ssh_config, options=()):
    """`ssh -G` (no network): only an allowlist is kept. Used to prove ControlMaster/ControlPath/proxy state."""
    cmd = ["ssh", "-G", "-o", "ControlMaster=no", "-o", "ControlPath=none"]
    if ssh_config:
        cmd += ["-F", ssh_config]
    for opt in options:
        cmd += ["-o", opt]
    cmd += ["--", dest]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        return None
    keep = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        if k in ("controlmaster", "controlpath", "proxyjump", "proxycommand", "stricthostkeychecking", "kexalgorithms",
                 "hostkeyalgorithms", "pubkeyacceptedalgorithms", "ciphers", "macs", "casignaturealgorithms"):
            keep[k] = v.strip()
    return keep


def run(dest, ssh_config=None, timeout=10, options=()):
    if not DEST.fullmatch(dest) or dest.startswith("-"):
        raise SystemExit("refusing destination with unexpected characters")
    cmd = ["ssh", "-vvv", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % int(timeout),
           "-o", "ControlMaster=no", "-o", "ControlPath=none",  # never reuse an existing (possibly classical) session
           "-o", "StrictHostKeyChecking=yes"]
    if ssh_config:
        cmd += ["-F", ssh_config]
    for opt in options:
        key, _, val = opt.partition("=")
        if key.lower() not in OPTION_ALLOW or not re.fullmatch(r"[A-Za-z0-9@._+,\-:]{1,300}", val):
            raise SystemExit("ssh option not allowed: %s" % key)
        cmd += ["-o", opt]
    cmd += ["--", dest, "true"]
    cfg = effective_client_config(dest, ssh_config, options)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 20, stdin=subprocess.DEVNULL)
    facts = parse(p.stderr)      # stdout is deliberately NOT parsed: it is controlled by the remote server
    facts["untrusted_stdout_ignored"] = bool(p.stdout.strip())
    facts["ssh_exit_status"] = p.returncode
    if p.returncode != 0 and facts["outcome"] == "authenticated":
        facts["outcome"] = "unknown"          # the client itself did not report success
    facts["client_config_checked"] = cfg is not None
    facts["via_proxy"] = bool(cfg and (cfg.get("proxyjump", "none") not in ("none", "") or cfg.get("proxycommand", "none") not in ("none", "")))
    facts["mux_disabled"] = bool(cfg and cfg.get("controlpath", "none") == "none" and cfg.get("controlmaster") in ("false", "no"))
    facts["client_config"] = cfg
    return facts


def to_evidence(facts):
    """Map allowlisted facts to the policy-engine `connection` dict. Unprovable facts become None/invalid -> UNKNOWN.

    Returns (connection_dict, limitations). A proxied connection or conflicting diagnostics is NOT returned as proof."""
    lim = []
    stages = [{k: s[k] for k in ("method", "signature_performed", "sig_algorithm", "succeeded")} for s in facts.get("auth_stages", [])]
    ok = facts.get("outcome") == "authenticated" and not facts.get("conflicts") and facts.get("ssh_exit_status", 0) == 0
    if facts.get("conflicts"):
        lim.append("conflicting duplicate diagnostics (possible server-side injection)")
    if facts.get("via_proxy"):
        lim.append("ProxyJump/ProxyCommand hops are not individually proven by this record")
    if facts.get("client_config_checked") is not True:
        lim.append("effective client config not checked")
    cs, sc = facts.get("cipher_c2s"), facts.get("cipher_s2c")
    hk = facts.get("host_key_algorithm")
    key_types = [s.get("key_type") for s in facts.get("auth_stages", []) if s.get("signature_performed")]
    user_cert = None if not key_types else any(str(t).upper().endswith("-CERT") for t in key_types if t)
    c = {"kex": facts.get("kex"), "host_sig": hk, "outcome": facts.get("outcome"),
         "auth_final_success": bool(ok), "auth_stages": stages,
         "cipher_c2s": cs, "cipher_s2c": sc,
         "mux_reused": bool(facts.get("mux_reused")), "mux_disabled": bool(facts.get("mux_disabled")),
         "host_cert": {"present": bool(facts.get("server_host_cert")) or (hk is not None and "-cert" in hk), "ca_sig": None,
                       "cert_id": facts.get("server_host_cert_id")} if hk else None,
         "user_cert": {"present": user_cert, "ca_sig": None} if user_cert is not None else None}
    return c, lim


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
