#!/usr/bin/env python3
"""Allowlist sanitiser for `sshd -T` / `ssh -G` style "keyword value" output (stdlib only).

Rules (privacy policy 3.2):
  * ALLOWLIST first: only known keys survive, only with values matching a strict
    per-key shape. Everything else is dropped - not "redacted by regex".
  * The deny-list TRIPWIRE is a last-line check only. If it fires, the whole output
    is suppressed (fail closed) and nothing is returned.
  * Run this inside the pipeline BEFORE output reaches the model:
        sudo sshd -T | python3 scripts/output_filter.py

Free-form values (AllowUsers, ListenAddress, HostKey paths, Match blocks, ...) are
never shown: only "set" / entry counts.
"""
import re
import sys


class Unsafe(Exception):
    pass


ALGO_LIST = re.compile(r"[A-Za-z0-9@.,_+\-]+")
BOOL = re.compile(r"(?:yes|no|true|false|always|none|delayed|confirm|ask|auto)", re.I)
INT = re.compile(r"-?\d{1,6}")
TIME = re.compile(r"\d{1,6}[smhdw]?")
WORD = re.compile(r"[A-Za-z0-9_.\-:]{1,64}")

_ALGOS = ("kexalgorithms ciphers macs hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes "
          "casignaturealgorithms hostbasedacceptedalgorithms authenticationmethods").split()
_BOOLS = ("passwordauthentication pubkeyauthentication kbdinteractiveauthentication challengeresponseauthentication "
          "permitrootlogin permitemptypasswords usepam hostbasedauthentication gssapiauthentication kerberosauthentication "
          "strictmodes allowagentforwarding allowtcpforwarding x11forwarding permittunnel gatewayports permituserenvironment "
          "permittty compression streamlocalbindunlink disableforwarding tcpkeepalive usedns").split()
_INTS = "maxauthtries maxsessions port clientaliveinterval clientalivecountmax requiredrsasize".split()
_TIMES = "logingracetime unusedconnectiontimeout".split()
_WORDS = "maxstartups loglevel rekeylimit ipqos fingerprinthash warnweakcrypto persourcemaxstartups".split()
_COUNTS = ("permitopen permitlisten allowusers allowgroups denyusers denygroups listenaddress hostkey include match").split()
_PRESENT = ("authorizedkeysfile authorizedkeyscommand authorizedprincipalsfile trustedusercakeys revokedkeys banner "
            "subsystem forcecommand rdomain versionaddendum persourcepenalties").split()

ALLOWED = {}
for names, shape in ((_ALGOS, "algos"), (_BOOLS, "bool"), (_INTS, "int"), (_TIMES, "time"),
                     (_WORDS, "word"), (_COUNTS, "count"), (_PRESENT, "present")):
    for n in names:
        ALLOWED[n] = shape

TRIPWIRE = [re.compile(p, re.I) for p in (
    r"-----BEGIN [A-Z0-9 ]*-----",
    r"\b(?:SHA256|MD5):[A-Za-z0-9+/=:]{16,}",
    r"\bssh-(?:ed25519|rsa|dss)\s+AAAA",
    r"\becdsa-sha2-\S+\s+AAAA",
    r"\bsk-\S+@openssh\.com\s+AAAA",
    r"\bAAAA[A-Za-z0-9+/]{40,}={0,2}",
    r"\b(?:ghp|gho|github_pat|glpat|xox[abp])_?[A-Za-z0-9]{16,}",
    r"\bAKIA[0-9A-Z]{12,}",
    r"(?:password|passphrase|secret|token)\s*[=:]\s*\S{3,}",
)]

# Lines whose VALUE we never print; they may legitimately contain file paths.
_PATH_KEYS = re.compile(r"\A\s*(?:hostkey|authorizedkeysfile|include|trustedusercakeys|revokedkeys|"
                        r"authorizedkeyscommand|authorizedprincipalsfile)\s", re.I)


def tripwire(text):
    for rx in TRIPWIRE:
        if rx.search(text):
            raise Unsafe("sensitive-looking content detected; output suppressed (fail closed)")


def sanitize_config(text):
    tripwire("".join(l for l in text.splitlines(True) if not _PATH_KEYS.match(l)))
    facts, dropped = {}, 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        shape = ALLOWED.get(key)
        if shape is None:
            dropped += 1
            continue
        ok = {"algos": lambda v: ALGO_LIST.fullmatch(v), "bool": lambda v: BOOL.fullmatch(v),
              "int": lambda v: INT.fullmatch(v), "time": lambda v: TIME.fullmatch(v),
              "word": lambda v: WORD.fullmatch(v), "count": lambda v: True, "present": lambda v: True}[shape](value)
        if not ok:
            facts[key] = "[invalid-value-dropped]"
        elif shape == "count":
            facts[key] = facts.get(key, 0) + 1 if isinstance(facts.get(key), int) else 1
        elif shape == "present":
            facts[key] = "set"
        else:
            facts[key] = value
    return {"facts": facts, "dropped_lines": dropped}


def render(result):
    lines = []
    for k, v in result["facts"].items():
        if isinstance(v, int):
            lines.append("%s: (%d entr%s, values not shown)" % (k, v, "y" if v == 1 else "ies"))
        else:
            lines.append("%s: %s" % (k, v))
    lines.append("(%d non-allowlisted line(s) dropped)" % result["dropped_lines"])
    return "\n".join(lines) + "\n"


def run(text):
    return render(sanitize_config(text))


if __name__ == "__main__":
    try:
        sys.stdout.write(run(sys.stdin.read()))
    except Unsafe as e:
        sys.stderr.write("BLOCKED: %s\n" % e)
        sys.exit(3)
