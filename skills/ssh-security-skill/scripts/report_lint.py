#!/usr/bin/env python3
"""Lint reports/templates for identifying or secret data (stdlib only).

Heuristic by design: a clean result means "nothing obvious found", not "safe".
Reports must use pseudonyms (server-a), documentation IP ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and example.* hostnames.

  report_lint.py FILE [FILE ...]      exit 0 clean, 1 findings
"""
import ipaddress
import re
import sys

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "127.0.0.0/8", "0.0.0.0/32")]
OK_DOMAINS = ("example.com", "example.net", "example.org", "openssh.com", "openssh.org", "ietf.org", "nist.gov",
              "cisa.gov", "nvd.nist.gov", "ubuntu.com", "debian.org", "github.com", "cve.org", "mitre.org", "ncsc.gov.uk",
              "nsa.gov", "kamal-deploy.org", "rubygems.org", "claude.com", "anthropic.com", "agentskills.io",
              "redhat.com", "fedoraproject.org", "archlinux.org", "kernel.org", "openbsd.org", "cloudflare.com", "libssh.org", "greenend.org.uk")
OK_TLD_PSEUDO = (".example", ".test", ".invalid", ".localhost", ".internal-example")
HOST = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|cloud|ru|de|eu|me|info|xyz|gov|edu|uk|fr|nl|ge|us|co|sh|ai))\b", re.I)

PATTERNS = [
    ("private-key-block", re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|OPENSSH)[A-Z0-9 ]*-----")),
    ("public-key-blob", re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)\s+AAAA[0-9A-Za-z+/=]{20,}")),
    ("fingerprint", re.compile(r"\b(?:SHA256|MD5):[A-Za-z0-9+/=:]{16,}")),
    ("token", re.compile(r"\b(?:ghp|gho|github_pat|glpat|xox[abp])_?[A-Za-z0-9]{16,}|\bAKIA[0-9A-Z]{12,}|\bBearer\s+[A-Za-z0-9._~+/-]{12,}")),
    ("credential-assignment", re.compile(r"\b(?:password|passphrase|secret|api[_-]?key|token)\s*[=:]\s*(?!<|\[|\{|\*|REDACTED|none|yes|no|\"?\"?$)\S{4,}", re.I)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|net|org)\b)[A-Za-z0-9-]+\.[A-Za-z]{2,}\b")),
    ("known-hosts-line", re.compile(r"^\S+\s+(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-\S+)\s+AAAA", re.M)),
]


def scan_text(text):
    out = []
    for name, rx in PATTERNS:
        for m in rx.finditer(text):
            if name == "email" and re.search(r"@(?:openssh|libssh|ietf|users\.noreply)", m.group(0)):
                continue
            out.append((name, m.group(0)[:40]))
    for m in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if not any(ip in n for n in DOC_NETS) and not re.search(r"\b(?:OpenSSH_|version|v)\s*$", text[max(0, m.start() - 12):m.start()]):
            out.append(("non-documentation-ip", m.group(0)))
    for m in re.finditer(r"(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", text, re.I):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if not any(ip in n for n in DOC_NETS if n.version == 6):
            out.append(("non-documentation-ipv6", m.group(0)))
    for m in HOST.finditer(text):
        h = m.group(1).lower()
        if h.endswith(OK_DOMAINS) or h.endswith(OK_TLD_PSEUDO) or re.fullmatch(r"[\w-]+\.(?:md|rb|py|yml|yaml|json|sh|conf|txt|toml)", h):
            continue
        out.append(("real-looking-hostname", h))
    return out


REQUIRED_ROWS = ["PQ Key Exchange", "PQ Host Authentication", "PQ User Authentication", "PQ CA Signatures", "Symmetric Encryption",
                 "Integrity Protection", "Classical Fallback Disabled", "Downgrade Protection", "Network Bypass Protection",
                 "Effective Configuration", "Software Security", "Deployment Transport", "Backup Transport", "Recovery Access",
                 "Approved Exceptions"]
NOT_PASS = ("FAIL", "UNKNOWN", "BLOCKED", "PARTIAL", "APPROVED_EXCEPTION")


def lint_claims(text):
    """quantum-strict report rules: complete matrix, no 'fully protected' claim next to a non-PASS row."""
    out = []
    statuses = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and cells[0] in REQUIRED_ROWS:
            statuses[cells[0]] = cells[-1].replace("`", "").strip()
    if not statuses:
        return out
    for r in REQUIRED_ROWS:
        if r not in statuses:
            out.append(("matrix-row-missing", r))
    bad = [r for r, st in statuses.items() if st in NOT_PASS]
    claim = re.search(r"fully protected|fully compliant|security status:\s*PASS|полностью защищ", text, re.I)
    if bad and claim:
        out.append(("false-pass-claim", "claims full protection while %d row(s) are not PASS" % len(bad)))
    for r, st in statuses.items():
        if st == "PASS" and re.search(r"\b(?:not tested|no evidence|unknown)\b", text.split(r, 1)[1].split("\n", 1)[0], re.I):
            out.append(("pass-without-evidence", r))
    if "Security status" not in text or "Operational status" not in text:
        out.append(("status-split-missing", "security status and operational status must be shown separately"))
    lvl = re.search(r"Enforcement level:\s*(ADVISORY|HOOK_ENFORCED|ISOLATED_ENFORCEMENT)", text)
    if not lvl:
        out.append(("enforcement-level-missing", "report must state `Enforcement level: ADVISORY|HOOK_ENFORCED|ISOLATED_ENFORCEMENT` next to the security status"))
    elif lvl.group(1) != "ISOLATED_ENFORCEMENT" and re.search(r"cannot be bypassed|guaranteed enforcement|enforcement is guaranteed|невозможно обойти", text, re.I):
        out.append(("enforcement-overclaim", "only ISOLATED_ENFORCEMENT may be described as hard to bypass, and then only within its stated boundary"))
    return out


def scan_file(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return scan_text(f.read())


def main(argv):
    bad = 0
    for p in argv:
        with open(p, encoding="utf-8", errors="replace") as _f:
            for kind, sample in lint_claims(_f.read()):
                bad += 1
                print("%s: %s (%s)" % (p, kind, sample))
        for kind, sample in scan_file(p):
            bad += 1
            # never echo the full match: it may be the secret itself
            print("%s: %s (%s...)" % (p, kind, sample[:6]))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
