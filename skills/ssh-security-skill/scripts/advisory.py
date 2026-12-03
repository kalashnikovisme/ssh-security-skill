#!/usr/bin/env python3
"""Vulnerability status that respects distribution security backports (stdlib only).

Rule: an old UPSTREAM version number alone never makes a distro package "vulnerable".
Distros backport fixes without changing the upstream version. Verdicts:

  patched     installed package version >= distro-fixed version (authoritative)
  vulnerable  installed package version <  distro-fixed version, or an
              upstream-built binary older than the upstream-fixed version
  unknown     distro package with only upstream info: consult the distro tracker

  advisory.py verdict --origin distro|upstream --installed 1:9.6p1-3ubuntu13.5 \
        [--distro-fixed 1:9.6p1-3ubuntu13.8] [--upstream-installed 9.6p1 --upstream-fixed 9.8p1]
"""
import argparse
import re
import sys


def _order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a, b):
    """dpkg-style comparison of one version fragment (also a good approximation for rpmvercmp)."""
    a, b = a or "", b or ""
    while a or b:
        pa = re.match(r"\D*", a).group(0)
        pb = re.match(r"\D*", b).group(0)
        a, b = a[len(pa):], b[len(pb):]
        for i in range(max(len(pa), len(pb))):
            ca = _order(pa[i]) if i < len(pa) else 0
            cb = _order(pb[i]) if i < len(pb) else 0
            if ca != cb:
                return -1 if ca < cb else 1
        na = re.match(r"\d*", a).group(0)
        nb = re.match(r"\d*", b).group(0)
        a, b = a[len(na):], b[len(nb):]
        ia, ib = int(na or 0), int(nb or 0)
        if ia != ib:
            return -1 if ia < ib else 1
    return 0


def split_version(v):
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    rev = ""
    if "-" in v:
        v, rev = v.rsplit("-", 1)
    return epoch, v, rev


def compare(v1, v2):
    e1, u1, r1 = split_version(v1)
    e2, u2, r2 = split_version(v2)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    c = _cmp_part(u1, u2)
    return c if c else _cmp_part(r1, r2)


def verdict(origin, installed=None, distro_fixed=None, upstream_installed=None, upstream_fixed=None):
    if origin == "distro":
        if installed and distro_fixed:
            if compare(installed, distro_fixed) >= 0:
                return "patched", "package version is at or above the distro fixed version (backports count)"
            return "vulnerable", "package version is below the distro fixed version"
        return "unknown", "distro package: upstream version alone is not evidence; check the distro security tracker for this package"
    if origin == "upstream":
        if upstream_installed and upstream_fixed:
            if compare(upstream_installed, upstream_fixed) >= 0:
                return "patched", "upstream build at or above the fixed upstream version"
            return "vulnerable", "upstream build below the fixed upstream version (no distro backports apply)"
    return "unknown", "insufficient information"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["verdict", "compare"])
    ap.add_argument("--origin", choices=["distro", "upstream"])
    ap.add_argument("--installed"); ap.add_argument("--distro-fixed")
    ap.add_argument("--upstream-installed"); ap.add_argument("--upstream-fixed")
    ap.add_argument("versions", nargs="*")
    a = ap.parse_args()
    if a.cmd == "compare":
        print(compare(*a.versions)); return
    v, why = verdict(a.origin, a.installed, a.distro_fixed, a.upstream_installed, a.upstream_fixed)
    print("%s: %s" % (v, why))
    sys.exit({"patched": 0, "unknown": 1, "vulnerable": 2}[v])


if __name__ == "__main__":
    main()
