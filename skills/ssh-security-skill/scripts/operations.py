#!/usr/bin/env python3
"""Typed operations and effect analysis (stdlib only, no shell, no network).

WHY: a command is not safe because the agent filed it under "upgrade". This module derives the EFFECTS of a command from its
parsed arguments and, for configuration changes, from the actual candidate file versus the current file. An effect is a
VIOLATION the operation would create or widen:

  enable_algorithm   a classical (non-PQ-safe) algorithm becomes usable for a purpose (kex/host_sig/user_sig/ca_sig)
  open_listener      a new listener (interface, port); exposure = loopback | internal | public
  weaken_auth        password / keyboard-interactive / hostbased / empty passwords / root login enabled
  enable_forwarding  TCP / stream-local / X11 / tunnel forwarding or gateway ports enabled
  disable_compensating  AllowUsers/AllowGroups removed (least privilege lost)
  open_firewall      a firewall rule that admits a port

analyze() returns Effects(known, violations, post, notes):
  known=False  effects cannot be determined reliably (arbitrary command, Include that cannot be read, Match Exec, ...).
               An unknown operation is NEVER allowed on the strength of a "transitional" label.
  violations   every violation the operation creates; each must be covered by its own exception (exceptions.py)
  post         evidence checks that must be re-collected AFTER the operation before anything is called verified
Commands with shell operators (; | & < > ` $( newline) are never typed operations.
"""
import fnmatch
import glob
import os
import re
import shlex
import sys
from collections import namedtuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy_engine as pe  # noqa: E402

Effects = namedtuple("Effects", "known violations post notes op")
POST_CONFIG = ("server.config", "paths.listening", "software.version")
SHELL_META = re.compile(r"[;|&<>`\n\r]|\$\(|\$\{")

ALG_KEYS = {"kexalgorithms": "kex", "hostkeyalgorithms": "host_sig", "pubkeyacceptedalgorithms": "user_sig",
            "casignaturealgorithms": "ca_sig", "hostbasedacceptedalgorithms": "user_sig"}
# effective default when a keyword is absent (OpenSSH defaults are permissive: removing a restriction WEAKENS)
WEAK = {"passwordauthentication": ("yes", "yes"), "permitemptypasswords": ("yes", "no"), "permitrootlogin": ("yes", "prohibit-password"),
        "kbdinteractiveauthentication": ("yes", "yes"), "hostbasedauthentication": ("yes", "no"),
        "allowtcpforwarding": ("yes|all|local|remote", "yes"), "allowstreamlocalforwarding": ("yes|all|local|remote", "yes"),
        "gatewayports": ("yes|clientspecified", "no"), "x11forwarding": ("yes", "no"), "permittunnel": ("yes|point-to-point|ethernet", "no")}
FORWARD = {"allowtcpforwarding", "allowstreamlocalforwarding", "gatewayports", "x11forwarding", "permittunnel"}
NAME_ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fd[0-9a-f]{2}:|fc[0-9a-f]{2}:)")


def exposure_of(addr):
    """Only LITERAL IP addresses are classified as loopback/internal. A host NAME (even 127.evil.example) can resolve anywhere: public."""
    import ipaddress
    a = (addr or "").strip().strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "public"
    nets = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10", "169.254.0.0/16")
    if any(ip.version == ipaddress.ip_network(n).version and ip in ipaddress.ip_network(n) for n in nets):
        return "internal"
    return "public"       # documentation ranges (203.0.113.0/24 ...) are treated as public, like any routable address


class ConfigUnknown(Exception):
    pass


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def parse_sshd(text, base_dir="/etc/ssh", depth=0, read=_read):
    """Return {(scope, keyword): [values]}. scope '' is global. Raises ConfigUnknown for what cannot be resolved."""
    if depth > 5:
        raise ConfigUnknown("Include nesting too deep")
    out, scope = {}, ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        kw, val = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
        if "=" in kw:
            kw, _, rest = kw.partition("=")
            val = (rest + " " + val).strip()
        if kw == "match":
            if re.search(r"\bexec\b", val, re.I):
                raise ConfigUnknown("Match Exec cannot be evaluated")
            scope = "" if val.lower() == "all" else val
            continue
        if kw == "include":
            for pat in val.split():
                pat = pat if os.path.isabs(pat) else os.path.join(base_dir, pat)
                files = sorted(glob.glob(pat))
                if not files and not any(c in pat for c in "*?["):
                    raise ConfigUnknown("Include file not readable: %s" % os.path.basename(pat))
                for fn in files:
                    try:
                        sub = parse_sshd(read(fn), os.path.dirname(fn), depth + 1, read)
                    except OSError:
                        raise ConfigUnknown("Include file not readable: %s" % os.path.basename(fn))
                    for k, v in sub.items():
                        if k[0] == "" and scope:
                            k = (scope, k[1])
                        out.setdefault(k, []).extend(v)
            continue
        kw = NAME_ALIASES.get(kw, kw)
        out.setdefault((scope, kw), []).append(val.strip().strip('"'))
    return out


def _first(cfg, scope, kw):
    v = cfg.get((scope, kw)) or (cfg.get(("", kw)) if scope else None)
    return v[0].lower() if v else None


def _alg_names(value):
    """Names that become usable. A '+' or '-' or '^' prefix modifies the default list; absent keyword = defaults."""
    if value is None:
        return {"<openssh-default-list>"}
    names = set()
    mod = value[:1] if value[:1] in "+-^" else ""
    body = value[1:] if mod else value
    for n in body.split(","):
        n = n.strip()
        if n and mod != "-":
            names.add(n)
    if mod in ("+", "^", "-"):
        names.add("<openssh-default-list>")      # defaults stay active (classical members included)
    return names


def _classical(name, role, db):
    if name == "<openssh-default-list>":
        return True
    if "*" in name or "?" in name:
        return True
    return pe.pq_safe(name, db, role) is not True


def violations_of(cfg, db):
    """Set of hashable violation tuples describing everything that is weak in `cfg`."""
    out = set()
    scopes = {s for s, _ in cfg} | {""}
    hostbased_on = any((_first(cfg, sc, "hostbasedauthentication") or "no") == "yes" for sc in scopes)
    for sc in scopes:
        for kw, role in ALG_KEYS.items():
            if kw == "hostbasedacceptedalgorithms" and not hostbased_on:
                continue            # the list is not used while host-based authentication is off
            if sc and (sc, kw) not in cfg:
                continue
            vals = cfg.get((sc, kw)) or cfg.get(("", kw))
            for n in _alg_names(vals[0] if vals else None):
                if _classical(n, role, db):
                    out.add(("enable_algorithm", sc, role, n))
        for kw, (weak, default) in WEAK.items():
            if sc and (sc, kw) not in cfg:
                continue
            v = _first(cfg, sc, kw) or default
            if re.fullmatch(weak, v):
                out.add(("enable_forwarding" if kw in FORWARD else "weaken_auth", sc, kw, v))
    for sc in scopes:
        for kw, role in (("ciphers", "cipher"), ("macs", "mac")):
            vals = cfg.get((sc, kw))
            if not vals:
                continue
            for n in _alg_names(vals[0]):
                if n == "<openssh-default-list>" or pe.sym_status(n, role, db)[0] != pe.PASS:
                    out.add(("enable_algorithm", sc, role, n))
        for kw in ("authorizedkeyscommand", "permituserenvironment", "permituserrc", "trustedusercakeys", "authenticationmethods"):
            v = _first(cfg, sc, kw) if (sc, kw) in cfg or (not sc and ("", kw) in cfg) else None
            if v and v not in ("no", "none", ""):
                out.add(("weaken_auth", sc, kw, v))
    classical = any(v[0] == "enable_algorithm" for v in out)
    ports = [int(p) for p in (cfg.get(("", "port")) or [])] or [22]
    addrs = [re.sub(r":\d+$", "", a.strip("[]")) if a.count(":") == 1 else a.strip("[]") for a in (cfg.get(("", "listenaddress")) or [""])]
    for a in addrs:
        for p in ports:
            ex = exposure_of(a)
            if ex == "public" or classical:       # a PQ-only listener on loopback/internal is no violation; a public one, or any listener of a classical-capable config, is
                out.add(("open_listener", "", "%s:%d" % (a or "*", p), ex))
    if not (cfg.get(("", "allowusers")) or cfg.get(("", "allowgroups"))):
        out.add(("disable_compensating", "", "least_privilege_user", "no AllowUsers/AllowGroups"))
    return out


def config_effects(old_text, new_text, base_dir="/etc/ssh", read=_read, db=None):
    """Violations present in NEW and not already present in OLD (an existing weakness being kept is not created by this change).
    An OLD configuration that left a list at the OpenSSH default already allowed every classical name there."""
    db = db or pe.load_db()
    new = violations_of(parse_sshd(new_text, base_dir, read=read), db)
    old = violations_of(parse_sshd(old_text, base_dir, read=read), db) if old_text is not None else set()
    res = []
    for v in sorted(new - old):
        if v[0] == "enable_algorithm" and ("enable_algorithm", v[1], v[2], "<openssh-default-list>") in old:
            continue
        res.append(v)
    return [dict(kind=v[0], principal=v[1] or None, **_fields(v)) for v in res]


def _fields(v):
    if v[0] == "enable_algorithm":
        return {"purpose": v[2], "algorithm": v[3]}
    if v[0] == "open_listener":
        host, _, port = v[2].rpartition(":")
        return {"interface": host, "port": int(port), "exposure": v[3]}
    if v[0] in ("weaken_auth", "enable_forwarding"):
        return {"setting": v[2], "value": v[3]}
    return {"setting": v[2]}


# ------------------------------------------------------------------ typed operations
SSHD_UNITS = re.compile(r"^(ssh|sshd)(@[\w.-]+)?(\.service|\.socket)?$")
PKG = {"pacman": (("-S", "-Sy", "-Su", "-Syu"), ("--noconfirm", "--needed"), ("openssh",)),
       "apt-get": (("install", "--only-upgrade"), ("-y", "--no-install-recommends"), ("openssh-server", "openssh-client", "openssh-sftp-server")),
       "apt": (("install", "--only-upgrade"), ("-y",), ("openssh-server", "openssh-client", "openssh-sftp-server")),
       "dnf": (("upgrade", "update", "install"), ("-y",), ("openssh", "openssh-server", "openssh-clients"))}
SKILL_SCRIPTS = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
RG_CMD_ALLOW = {"--validate-cmd": ("sshd -t -f {file}", "true {file}"), "--reload-cmd": ("systemctl reload sshd", "systemctl reload sshd.service", "true")}


def _unknown(why):
    return Effects(False, [], (), [why], None)


def analyze(command, current_config_path=None, read=_read, db=None):
    """Effects of ONE command. Anything that is not a recognised typed operation with checkable parameters is UNKNOWN."""
    if SHELL_META.search(command):
        return _unknown("shell operators: the effect of a compound command cannot be determined")
    try:
        argv = shlex.split(command)
    except ValueError:
        return _unknown("command cannot be parsed")
    if not argv:
        return _unknown("empty command")
    argv = [a for a in argv]
    if argv[0] == "sudo":
        argv = argv[1:]
        if not argv or argv[0].startswith("-"):
            return _unknown("sudo options are not analysed")
    exe = os.path.basename(argv[0])
    args = argv[1:]
    try:
        if exe == "sshd" and (args == ["-t"] or (len(args) == 3 and args[0] == "-t" and args[1] == "-f")):
            return Effects(True, [], (), ["configuration test, no effect"], "sshd_test")
        if exe == "systemctl" and len(args) >= 2 and args[0] in ("reload", "restart", "start", "try-reload-or-restart", "reload-or-restart") \
                and all(SSHD_UNITS.match(u) for u in args[1:]):
            return Effects(True, [], POST_CONFIG, ["reload applies the on-disk config; the gate requires it to equal the audited, fingerprinted state"], "service_reload")
        if exe == "systemctl" and len(args) >= 2 and args[0] in ("stop", "disable", "mask") and all(SSHD_UNITS.match(u) for u in args[1:]):
            return Effects(True, [], (), ["stopping an SSH unit: lockout risk, handled by the last-access gate"], "service_stop")
        if exe in PKG:
            verbs, flags, pkgs = PKG[exe]
            vs = [x for x in args if x in verbs]
            fl = [x for x in args if x.startswith("-") and x not in verbs]
            names = [x for x in args if not x.startswith("-") and x not in verbs]
            if len(vs) == 1 and all(f in flags for f in fl) and names and all(n in pkgs for n in names) and len([x for x in args if x.startswith("-S") or x in verbs]) == 1:
                return Effects(True, [], POST_CONFIG, ["OpenSSH package update; package scripts may rewrite config: re-verify after"], "package_update")
            return _unknown("package command with options, removals or packages outside the OpenSSH allowlist")
        if exe.startswith("python") and len(args) >= 2 and os.path.realpath(args[0]) == os.path.join(SKILL_SCRIPTS, "rollback_guard.py") or os.path.realpath(argv[0]) == os.path.join(SKILL_SCRIPTS, "rollback_guard.py"):
            a = args[1:] if exe.startswith("python") else args
            opts = [x for x in a if x.startswith("--")]
            if len(opts) != len(set(opts)):
                return _unknown("repeated option: the file the command applies is ambiguous")
            o = {a[i]: a[i + 1] for i in range(len(a) - 1) if a[i].startswith("--")}
            for k, allowed in RG_CMD_ALLOW.items():
                if k in o and o[k] not in allowed:
                    return _unknown("%s is not on the allowlist (only fixed commands run)" % k)
            if a and a[0] == "restore":
                tgt = o.get("--target")
                if not tgt or not o.get("--backup-dir"):
                    return _unknown("restore needs --target and --backup-dir")
                bak = os.path.join(o["--backup-dir"], os.path.basename(tgt) + ".bak")
                try:
                    viol = config_effects(read(tgt) if os.path.exists(tgt) else None, read(bak), os.path.dirname(os.path.abspath(tgt)), read, db)
                except OSError:
                    return _unknown("backup not readable")
                except ConfigUnknown as ex:
                    return _unknown("backup cannot be fully analysed: %s" % ex)
                return Effects(True, viol, POST_CONFIG, ["restore analysed against the backup content"], "rollback_restore")
            if a and a[0] == "apply" and o.get("--target") and o.get("--candidate"):
                try:
                    new_t, old_t = read(o["--candidate"]), (read(o["--target"]) if os.path.exists(o["--target"]) else None)
                    viol = config_effects(old_t, new_t, os.path.dirname(os.path.abspath(o["--target"])), read, db)
                except OSError:
                    return _unknown("candidate or target config not readable")
                except ConfigUnknown as ex:
                    return _unknown("configuration cannot be fully analysed: %s" % ex)
                return Effects(True, viol, POST_CONFIG, ["effects computed from the candidate file versus the current file"], "config_apply")
        dc = args[1:] if exe.startswith("python") and args and os.path.realpath(args[0]) == os.path.join(SKILL_SCRIPTS, "do_console.py") else \
            (args if os.path.realpath(argv[0]) == os.path.join(SKILL_SCRIPTS, "do_console.py") else None)
        if dc is not None:
            return _do_console_effects(dc)
        if exe in ("ufw",) and args[:1] == ["allow"]:
            return Effects(True, [dict(kind="open_firewall", setting=" ".join(args))], POST_CONFIG, ["firewall rule admits traffic"], "firewall_allow")
        if exe in ("ufw",) and args[:1] in (["deny"], ["reject"], ["limit"]):
            return Effects(True, [], POST_CONFIG, ["restrictive firewall rule"], "firewall_deny")
    except (ValueError, IndexError):
        return _unknown("typed operation parameters invalid")
    return _unknown("not a recognised typed operation: effect unknown")


def _do_console_effects(a):
    """do_console.py: only `jit open` creates a violation (a firewall window for ONE port, covered by its own exception)."""
    if not a or a[0] in ("detect", "lint", "report", "render"):
        return Effects(True, [], (), ["read-only analysis / artifact rendering into a user-chosen directory; nothing is applied"], "do_console_read")
    if a[0] != "jit" or len(a) < 2:
        return _unknown("unknown do_console.py subcommand")
    opts = [x for x in a[2:] if x.startswith("--")]
    if len(opts) != len(set(opts)):
        return _unknown("repeated option: the effect is ambiguous")
    o = {a[i]: a[i + 1] for i in range(2, len(a) - 1) if a[i].startswith("--")}
    if a[1] == "open":
        if not re.fullmatch(r"\d{1,5}", o.get("--port", "")):
            return _unknown("jit open without an explicit --port")
        return Effects(True, [dict(kind="open_firewall", setting="do-console-jit:%s" % o["--port"])], POST_CONFIG,
                       ["time-limited firewall window (nftables set element with kernel timeout) for the console port"], "jit_open")
    if a[1] in ("close", "end-sessions", "status", "check-closed"):
        return Effects(True, [], (), ["closes access / ends sessions / reads state: restrictive or read-only"], "jit_" + a[1].replace("-", "_"))
    return _unknown("unknown jit action")


def input_files(command):
    """Files whose CONTENT determines the effect of the command (candidate and target of a config change)."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return []
    o = {argv[i]: argv[i + 1] for i in range(len(argv) - 1) if argv[i].startswith("--")}
    if any(os.path.basename(a) == "rollback_guard.py" for a in argv[:3]) and "apply" in argv and len([x for x in argv if x in ("--target", "--candidate")]) == 2:
        return [p for p in (o.get("--candidate"), o.get("--target")) if p]
    return []


def target_of(command):
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    t = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "--target"]
    return t[0] if len(t) == 1 else None


def main(argv):
    if len(argv) < 2 or argv[0] != "analyze":
        print("usage: operations.py analyze '<command>'")
        return 2
    e = analyze(argv[1])
    print("known=%s op=%s violations=%d post=%s notes=%s" % (e.known, e.op, len(e.violations), ",".join(e.post), "; ".join(e.notes)))
    return 0 if e.known else 10


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
