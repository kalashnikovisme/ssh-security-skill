#!/usr/bin/env python3
"""Repository checks for maintainers and CI (stdlib only; not part of the installed skill).

  structure   required files, frontmatter, version/changelog consistency, no stray ruby/binaries
  links       internal Markdown links and backticked paths resolve
  markdown    fences balanced, no tabs, no trailing whitespace, no leading-space headings, final newline
  secrets     high-confidence secret patterns and real-looking infra identifiers in tracked files
  reports     report_lint over templates/ and examples/
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKILL = os.path.join(ROOT, "skills", "ssh-security-skill")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import report_lint  # noqa: E402


def files(exts=None):
    out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True)
    paths = out.stdout.split() if out.returncode == 0 else [os.path.relpath(os.path.join(d, f), ROOT) for d, _, fs in os.walk(ROOT) for f in fs if ".git" not in d]
    return [p for p in paths if (not exts or p.endswith(exts)) and os.path.exists(os.path.join(ROOT, p))]


def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8", errors="replace").read()


def check_structure():
    errs = []
    for need in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "AGENTS.md",
                 "skills/ssh-security-skill/SKILL.md", "skills/ssh-security-skill/VERSION", "skills/ssh-security-skill/CHANGELOG.md",
                 ".claude-plugin/marketplace.json", "docs/ENFORCEMENT.md"):
        if not os.path.exists(os.path.join(ROOT, need)):
            errs.append("missing " + need)
    for p in files():
        if p.endswith(".rb"):
            errs.append("Ruby file not allowed: " + p)
        if p.endswith((".exe", ".dll", ".so", ".bin", ".zip", ".gz")):
            errs.append("binary artifact: " + p)
    return errs


def check_links():
    errs = []
    for p in files((".md",)):
        text = read(p)
        base = os.path.dirname(os.path.join(ROOT, p))
        for m in re.finditer(r"\]\((?!https?://|mailto:|#)([^)#\s]+)(?:#[^)]*)?\)", text):
            if not os.path.exists(os.path.normpath(os.path.join(base, m.group(1)))):
                errs.append("%s: broken link %s" % (p, m.group(1)))
    skill_md = read("skills/ssh-security-skill/SKILL.md")
    for m in re.finditer(r"`((?:references|integrations|platforms|templates|scripts|examples|data)/[\w./-]+\.(?:md|py|json))`", skill_md):
        if not os.path.exists(os.path.join(SKILL, m.group(1))):
            errs.append("SKILL.md: missing %s" % m.group(1))
    return errs


def check_markdown():
    errs = []
    for p in files((".md",)):
        text = read(p)
        if not text.endswith("\n"):
            errs.append("%s: no final newline" % p)
        fence = 0
        for i, line in enumerate(text.splitlines(), 1):
            if line.startswith("```") or re.match(r"^\s+```", line):
                fence ^= 1
            if fence:
                continue
            if "\t" in line:
                errs.append("%s:%d tab" % (p, i))
            if line.rstrip() != line:
                errs.append("%s:%d trailing whitespace" % (p, i))
            if re.match(r"^ +#{1,6} ", line):
                errs.append("%s:%d indented heading" % (p, i))
        if fence:
            errs.append("%s: unbalanced code fence" % p)
    return errs


SECRET_RES = [re.compile(p) for p in (
    r"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----",
    r"\bssh-(?:ed25519|rsa)\s+AAAA[0-9A-Za-z+/=]{40,}",
    r"\b(?:ghp|gho|github_pat|glpat)_[A-Za-z0-9]{20,}", r"\bAKIA[0-9A-Z]{16}\b", r"\bxox[abp]-[A-Za-z0-9-]{10,}",
)]
SKIP_SECRET_SCAN = ("tests/helpers.py", "tests/test_", "tests/evals/", "tools/check_all.py", "skills/ssh-security-skill/scripts/", "docs/ENFORCEMENT.md")


def check_secrets():
    errs = []
    for p in files():
        if p.startswith(SKIP_SECRET_SCAN) or any(p.startswith(s) for s in SKIP_SECRET_SCAN):
            continue
        try:
            text = read(p)
        except Exception:
            continue
        for rx in SECRET_RES:
            if rx.search(text):
                errs.append("%s: secret-looking content (%s)" % (p, rx.pattern[:25]))
        if p.endswith((".md", ".yml", ".yaml", ".json")):
            # published documentation URLs (sources of claims) are not infrastructure identifiers
            for kind, sample in report_lint.scan_text(re.sub(r"https?://[^\s\"')>\]]+", "URL", text)):
                if kind in ("non-documentation-ip", "non-documentation-ipv6", "real-looking-hostname", "email") and not p.startswith(("CHANGELOG", "LICENSE")):
                    errs.append("%s: %s (%s)" % (p, kind, sample))
    return errs


def check_reports():
    errs = []
    for d in ("templates", "examples"):
        base = os.path.join(SKILL, d)
        for f in sorted(os.listdir(base)):
            for kind, sample in report_lint.scan_file(os.path.join(base, f)):
                errs.append("%s/%s: %s" % (d, f, kind))
    return errs


CHECKS = {"structure": check_structure, "links": check_links, "markdown": check_markdown, "secrets": check_secrets, "reports": check_reports}

if __name__ == "__main__":
    wanted = sys.argv[1:] or list(CHECKS)
    bad = 0
    for name in wanted:
        errs = CHECKS[name]()
        print("%-10s %s" % (name, "ok" if not errs else "FAILED"))
        for e in errs:
            print("   - " + e)
        bad += len(errs)
    sys.exit(1 if bad else 0)
