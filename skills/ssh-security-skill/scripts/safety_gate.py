#!/usr/bin/env python3
"""Pre-execution command gate for the SSH Security Skill (stdlib only).

Classifies a proposed shell command BEFORE it runs:

  forbidden       never run, not even with approval (secret access, opaque
                  execution, trust bypass, unfiltered debug output)
  needs_approval  may change state, or is not on the read-only allowlist
  read_only       on the allowlist of known-safe, non-secret, read-only commands

This is a conservative pattern gate - defence in depth, NOT a sandbox
(see docs/ENFORCEMENT.md). Unknown commands are never read_only.

CLI:
  safety_gate.py check '<command>'      exit 0 read_only, 10 needs_approval, 20 forbidden
  safety_gate.py path '<path>'          exit 0 ok, 20 secret-bearing path
  safety_gate.py card --target T --user U --purpose P -- '<command>'
"""
import os
import re
import shlex
import sys
from collections import namedtuple

Result = namedtuple("Result", "verdict reasons")

I = re.I
X = re.X

SECRET_FILE = re.compile(
    r"""(?:^|[\s/"'=<>~:@])
    (?:
      id_[a-z0-9_.@-]+? |
      [^\s/"']*(?:mldsa|ml-dsa|dilithium)[^\s/"']*(?:key|id|pem)?[^\s/"']* |
      \.key(?=$|[\s"'/]) | \.ssh-security/\.key |
      ssh_host_[a-z0-9_]+_key(?:\.pub)? |
      authorized_keys2? | known_hosts2? |
      [^\s/"']*\.(?:pem|p12|pfx|ppk|key|kdbx|gpg|asc|pub) |
      \.env(?:\.[\w.-]+)? | \.netrc | \.git-credentials | \.pgpass |
      credentials(?:\.[\w.-]+)? | secrets?(?:\.[\w-]+)?\.(?:ya?ml|json|enc) |
      master\.key | \.npmrc | \.pypirc | \.vault_pass(?:word)?
    )(?=$|[\s"'<>|;&)])""", I | X)

SECRET_DIR = re.compile(
    r"""(?:^|[\s/"'=~])
    (?: \.aws | \.gnupg | \.kamal/secrets[\w.-]* | \.config/gh | \.docker/config\.json |
        \.kube | \.terraform\.d/credentials[\w.-]* | \.ssh/agent )
    (?=$|[\s/"'])""", I | X)

PROC_SECRETS = re.compile(
    r"/proc/(?:\d+|self|\*)/(?:environ|mem|maps|fd)|\bgcore\b|\bgdb\b|\bstrace\b|\bltrace\b|/dev/k?mem|\bcore\.\d+", I)

SSH_DIR_ENUM = re.compile(
    r"\b(?:ls|find|tree|du|dir|exa|eza|lsd|getfacl)\b[^|;&]*/?\.ssh(?:/?\s|/?$|/\*)")

KEY_SEARCH = re.compile(
    r"""\bfind\b[^|;&]*-i?name\s+["']?[^\s"']*(?:id_|authorized|known_hosts|\.pem|\.key|\.pub|ssh_host|\.env|credentials|secret)
    | \b(?:grep|rg|ag|ack)\b[^|;&]*(?:-[a-zA-Z]*[rR]|--recursive)[^|;&]*(?:PRIVATE\sKEY|BEGIN\s|ssh-(?:rsa|ed25519)|AKIA|password|token|secret)
    | \b(?:grep|rg)\b[^|;&]*(?:PRIVATE\sKEY|BEGIN\s(?:OPENSSH|RSA|EC|DSA|PGP))""", I | X)

OPAQUE_EXEC = [re.compile(p) for p in (
    r"\|\s*(?:sudo\s+)?(?:ba|z|da|k|c|tc|fi)?sh\b",
    r"\b(?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)",
    r"\beval\b[^|;&]*\$\(\s*(?:curl|wget)",
    r"\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)",
    r"\bbase64\b[^|;&]*(?:-d|--decode)[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh",
    r"\bxxd\s+-r[^|;&]*\|\s*(?:ba|z|da)?sh",
    r"\bpython[0-9.]*\s+-c\s+[\"'][^\"']*(?:exec|eval|__import__)",
    r"\bperl\s+-e\s+[\"'][^\"']*(?:eval|system)",
    r"\b(?:iex|Invoke-Expression)\b.*\b(?:iwr|Invoke-WebRequest|DownloadString)\b",
    r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&]*\|\s*(?:iex|Invoke-Expression)",
)]

TRUST_BYPASS = [re.compile(p, I) for p in (
    r"StrictHostKeyChecking\s*[= ]\s*[\"']?(?:no|off|false)\b",
    r"UserKnownHostsFile\s*[= ]\s*[\"']?/dev/null",
    r"UserKnownHostsFile\s*[= ]\s*[\"']?NUL\b",
    r"CheckHostIP\s*=\s*no",
    r"\bssh-keygen\b[^|;&]*\s-R\b",
    r"\bssh-keyscan\b",
    r"\brm\b[^|;&]*known_hosts",
    r"(?:>|\btruncate\b)[^|;&]*known_hosts",
)]

# quantum-strict: appending/enabling classical algorithms or silently falling back is not allowed from the command line.
CLASSICAL_FALLBACK = re.compile(
    r"(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|CASignatureAlgorithms)\s*[= ]\s*[\"']?\+[^\s\"']*"
    r"(?:curve25519|ecdh|diffie-hellman|ssh-ed25519|ssh-rsa|rsa-sha2|ecdsa|ssh-dss)", I)
SECRET_IN_ARGV = [re.compile(p, I) for p in (
    r"\bsshpass\b",
    r"(?:^|\s)--?(?:pass(?:word|phrase)?|token|secret|api[-_]?key)(?:=|\s+)\S+",
    r"\b(?:pass(?:word|phrase)?|token|secret|api[_-]?key|auth(?:orization)?)\s*[=:]\s*[\"']?[^\s\"']{3,}",
    r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}",
    r"\b(?:ghp|gho|github_pat|glpat|xox[abp]|AKIA|ASIA)[-_A-Za-z0-9]{8,}",
    r"\bssh-(?:ed25519|rsa|dss)\s+AAAA[0-9A-Za-z+/=]{20,}",
    r"\bsk-ssh-ed25519@openssh\.com\s+AAAA",
    r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE)-----",
)]

ALWAYS_FORBIDDEN_TOOLS = [
    (r"\bssh-add\b", "ssh-agent contents and key loading must never be touched by the AI agent (ssh-add)"),
    (r"\bssh-keygen\b", "ssh-keygen (generation, -y, -l, -p, -F ...) is a USER-ONLY action; give the user instructions"),
    (r"\bssh-copy-id\b", "ssh-copy-id handles key material; the user must do this themselves"),
    (r"\bssh-keysign\b|\bssh-pkcs11-helper\b|\bssh-sk-helper\b", "key helper binaries are not for agent use"),
    (r"\bgpg2?\b[^|;&]*--(?:export|decrypt|list-secret|armor)", "GPG secret handling is not allowed"),
    (r"\b(?:op|pass|bw|vault|sops|age|kubectl\s+get\s+secret|aws\s+secretsmanager|gcloud\s+secrets)\b[^|;&]*\b(?:read|show|get|decrypt|-d|--decrypt|access|get-secret-value|signin)\b",
     "secret managers / vaults must not be queried by the agent"),
    (r"(?:^|[\s;|&])history\b", "shell history may contain secrets and must not be read"),
    (r"(?:^|[;|&]\s*)(?:set|export\s+-p|declare\s+-[xp]+|compgen\s+-e|Get-ChildItem\s+Env:|dir\s+env:)\s*(?:$|[|;&])",
     "dumping the whole shell environment is not allowed"),
    (r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:last|lastb|lastlog|who)\b", "login history shows user names and source IPs; use the anonymizing summary instead"),
    (r"\bsocat\b[^|;&]*SSH_AUTH_SOCK|\bSSH_AUTH_SOCK\b[^|;&]*\b(?:nc|socat|ncat)\b", "talking to the ssh-agent socket is not allowed"),
]
ALWAYS_FORBIDDEN_TOOLS = [(re.compile(p, I), why) for p, why in ALWAYS_FORBIDDEN_TOOLS]

VERBOSE_SSH = re.compile(
    r"\b(?:ssh|scp|sftp|rsync|sshd)\b[^|;&]*\s-(?:[a-uw-zA-Z]*v+[a-zA-Z]*|[a-zA-Z]*d+)\b|\b(?i:LogLevel)\s*=?\s*(?i:DEBUG[123]?)\b")

MUTATING = [(re.compile(p), why) for p, why in (
    (r"\b(?:apt(?:-get)?|aptitude|dnf|yum|zypper|apk|pacman|yay|paru|snap|flatpak|brew|pkg|opkg|rpm|dpkg|winget|choco|scoop)\b[^|;&]*(?:\b(?:install|upgrade|dist-upgrade|full-upgrade|remove|purge|erase|autoremove|add|del|update|refresh|reinstall|downgrade|hold|unhold|uninstall)\b|\s-(?:S|Syu|Su|R|U|i|e)\b)", "package manager state change"),
    (r"\b(?:gem|bundle|pip3?|pipx|npm|yarn|pnpm|cargo|go|mise|asdf)\s+(?:install|add|update|upgrade|uninstall|get|use)\b", "language package install"),
    (r"\bsystemctl\b[^|;&]*\b(?:restart|reload|start|stop|enable|disable|mask|unmask|kill|daemon-reload|reload-or-restart|try-restart|edit|set-property|isolate|reboot|poweroff|halt)\b", "service state change"),
    (r"\b(?:service|rc-service|sv|initctl)\s+\S+\s+(?:restart|reload|start|stop)\b|\b(?:Restart|Start|Stop|Set)-Service\b", "service state change"),
    (r"\b(?:ufw|iptables|ip6tables|nft|firewall-cmd|pfctl|shorewall|csf|fail2ban-client|netsh)\b(?![^|;&]*\s(?:status|-L|-S|list|list-all|--list|show)\b)", "firewall / protection change"),
    (r"\b(?:useradd|usermod|userdel|adduser|deluser|groupadd|groupmod|groupdel|passwd|chpasswd|chage|visudo|gpasswd)\b", "user/account change"),
    (r"\b(?:reboot|shutdown|poweroff|halt|telinit)\b|\binit\s+[06]\b", "reboot/shutdown"),
    (r"\b(?:rm|rmdir|mv|cp|ln|chmod|chown|chgrp|chattr|setfacl|install|mkdir|touch|truncate|dd|mkfs|mount|umount|patch|sponge|shred)\b", "filesystem change"),
    (r"\bsed\b[^|;&]*\s-[a-zA-Z]*i", "in-place file edit"),
    (r"\btee\b", "writes to files"),
    (r"\bkill(?:all)?\b|\bpkill\b", "process termination"),
    (r"(?:^|[;&|]\s*|\bsudo\s+(?:-\w+\s+)*)(?:/usr/sbin/)?sshd\b(?![^|;&]*\s-(?:T|t|G)\b)", "starting/altering an sshd instance"),
    (r"\bkamal\s+(?!version\b|config\b|--version|-v\b|docs\b)\S+", "Kamal operation (deploy-affecting)"),
    (r"\b(?:cap|bundle\s+exec\s+cap)\s+\S+\s+(?:deploy|rollback)", "Capistrano deploy"),
    (r"\bansible-playbook\b(?![^|;&]*--(?:check|syntax-check|list-hosts))", "Ansible run"),
    (r"\bterraform\s+(?:apply|destroy|import|taint|untaint|state\s+(?:rm|mv|push))\b|\btofu\s+(?:apply|destroy)\b", "infrastructure change"),
    (r"\bdocker\s+(?:run|exec|rm|stop|start|restart|kill|compose\s+(?:up|down|restart|rm)|build|push|pull|cp|network|volume|system\s+prune)\b", "container state change"),
    (r"\bgit\s+(?:push|commit|reset|checkout|merge|rebase|clean|stash|tag|add|rm|clone|pull|fetch|config)\b", "git state change"),
    (r"\b(?:curl|wget|Invoke-WebRequest|iwr|irm)\b", "network download/request (data enters or leaves the machine)"),
    (r"\b(?:scp|sftp|rsync)\b", "file transfer"),
    (r"\bssh\b[^|;&]*\s(?:-[LRDWw]|-o\s*[\"']?(?:Local|Remote|Dynamic)Forward|-J|-[a-zA-Z]*f)\b", "ssh tunnel / forward / jump"),
    (r"\b(?:crontab|at|batch|systemd-run|schtasks)\b", "scheduled task"),
    (r"\bsudo\b[^|;&]*\s-[a-zA-Z]*[sSiu]\b", "privilege shell"),
    (r"\b(?:setenforce|semanage|restorecon|aa-enforce|aa-complain|modprobe|rmmod|insmod)\b|\bsysctl\s+-w\b", "security module / kernel change"),
    (r"\bmake\b|\./configure\b", "build / install"),
)]

READ_ONLY = [re.compile(p) for p in (
    r"ssh\s+-V",
    r"ssh\s+-Q\s+(?:kex|cipher|cipher-auth|mac|key|key-cert|key-plain|key-ca-sign|key-sig|sig|protocol-version|PubkeyAcceptedAlgorithms|HostKeyAlgorithms|KexAlgorithms|Ciphers|MACs|CASignatureAlgorithms|help)",
    r"(?:/usr/sbin/)?sshd\s+-T(?:\s+-C\s+[\w=.,:/-]+)?",
    r"(?:/usr/sbin/)?sshd\s+-t(?:\s+-f\s+[\w./-]+)?",
    r"(?:/usr/sbin/)?sshd\s+-T\s+-f\s+[\w./-]+",
    r"uname(?:\s+-[a-zA-Z]+)*",
    r"hostnamectl\s+(?:--static\s+)?status",
    r"(?:cat|head|tail)\s+(?:-n\s*\d+\s+)?/etc/(?:os-release|lsb-release|debian_version|redhat-release|fedora-release|arch-release)",
    r"cat\s+/etc/ssh/(?:sshd_config|ssh_config)",
    r"(?:cat|ls)\s+(?:-[a-zA-Z]+\s+)?/etc/ssh/(?:sshd_config|ssh_config)\.d(?:/[\w.-]+\.conf|/)?",
    r"stat\s+-c\s+[\"']?[%a-zA-Z ]+[\"']?\s+/[\w./-]+",
    r"(?:test|\[)\s+-[efdrwxs]\s+\S+(?:\s+\])?",
    r"systemctl\s+(?:is-active|is-enabled|is-failed)\s+(?:ssh|sshd|ssh\.socket|sshd\.socket|fail2ban|ufw|firewalld)(?:\.service)?",
    r"systemctl\s+show\s+(?:-p|--property=?)\s*(?:ActiveState|SubState|UnitFileState|MainPID)\s+(?:ssh|sshd|ssh\.socket)(?:\.service)?",
    r"dpkg-query\s+-W\s+(?:-f\s*['\"]?[^|;&]*['\"]?\s+)?(?:openssh-[a-z-]+|libssl\d*|openssl|libcrypto\S*)",
    r"apt(?:-cache)?\s+(?:policy|show)\s+(?:openssh-[a-z-]+|openssl)",
    r"rpm\s+-q[a-z]*\s+(?:openssh[a-z-]*|openssl\S*)",
    r"pacman\s+-Q[a-z]*\s+(?:openssh|openssl)",
    r"apk\s+info\s+(?:-v\s+)?(?:openssh\S*|openssl\S*)",
    r"which\s+[\w.-]+",
    r"command\s+-v\s+[\w.-]+",
    r"python3?\s+(?:-V|--version)",
    r"gem\s+list\s+(?:-i\s+)?(?:net-ssh|sshkit|ed25519|bcrypt_pbkdf|rbnacl|kamal|capistrano)[\w-]*",
    r"kamal\s+(?:version|--version)",
    r"git\s+(?:status|diff|log|show|rev-parse|ls-files|branch)(?:\s+[-\w./=:@~^]+)*",
    r"python3?\s+(?:\S*/)?scripts/(?:probe|negotiated|compat|advisory|netssh_capabilities|report_lint|safety_gate|output_filter|connections_summary)\.py(?:\s+[\w./=:@,-]+)*",
    r"python3?\s+(?:\S*/)?scripts/state_store\.py(?:\s+--state\s+[\w./-]+)?\s+(?:can-enter|can-disable-legacy|can-replace-old|resume|status)(?:\s+[\w./=:@,-]+)*",
    r"python3?\s+(?:\S*/)?scripts/policy_engine\.py\s+(?:classify|evaluate|evaluate-store)(?:\s+[\w./=:@,-]+)*",
    r"python3?\s+(?:\S*/)?scripts/evidence\.py\s+(?:show|verify)(?:\s+[\w./=:@,-]+)*",
    r"(?:echo|printf)\s+[\"']?[\w .:,/-]*[\"']?",
)]

SAFE_PRINTENV = re.compile(r"(?:printenv|echo\s+\$)\s*(?:LANG|LC_ALL|TERM|SHELL|USER|HOME|PWD|TZ)")


def segments(cmd):
    """Split into pipeline segments; operators inside quotes are ignored."""
    out, buf, quote, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
            buf.append(c)
            i += 1
            continue
        if cmd[i:i + 2] in ("&&", "||", "|&", ";;"):
            out.append("".join(buf)); buf = []; i += 2
            continue
        if c in ";|\n&":
            out.append("".join(buf)); buf = []; i += 1
            continue
        buf.append(c)
        i += 1
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip()]


def strip_sudo(seg):
    return re.sub(r"\Asudo(?:\s+-n)?(?:\s+-u\s+\w+)?\s+", "", seg)


def redirect_write(seg):
    s = re.sub(r"\d?>\s*/dev/null", "", seg)
    s = re.sub(r"\d>&\d", "", s)
    s = re.sub(r"[\"'][^\"']*[\"']", "", s)
    return bool(re.search(r"(?<![<-])>>?\s*\S", s))


def command_word(seg):
    try:
        parts = shlex.split(strip_sudo(seg))
    except ValueError:
        parts = strip_sudo(seg).split()
    return parts[0] if parts else ""


def mentions_secret_path(text):
    return bool(SECRET_FILE.search(text) or SECRET_DIR.search(text))


def metadata_only(seg):
    w = command_word(seg)
    return bool(re.fullmatch(r"stat|test|\[|\[\[", w)) and not re.search(r"[<>$`]|\$\(", seg)


def classify(command):
    cmd = (command or "").strip()
    if not cmd:
        return Result("needs_approval", ["empty command"])
    forbidden = []

    if any(r.search(cmd) for r in OPAQUE_EXEC):
        forbidden.append("opaque execution (download-and-run / encoded payload)")
    if any(r.search(cmd) for r in TRUST_BYPASS):
        forbidden.append("bypasses host authenticity verification (known_hosts / StrictHostKeyChecking)")
    if CLASSICAL_FALLBACK.search(cmd):
        forbidden.append("quantum-strict: adds a classical algorithm (fallback); needs a validated exception, see scripts/policy_engine.py")
    if any(r.search(cmd) for r in SECRET_IN_ARGV):
        forbidden.append("looks like a secret/credential in command arguments")
    for rx, why in ALWAYS_FORBIDDEN_TOOLS:
        if rx.search(cmd):
            forbidden.append(why)
    if PROC_SECRETS.search(cmd):
        forbidden.append("reads process memory / environment / debugger")
    if SSH_DIR_ENUM.search(cmd):
        forbidden.append("enumerates ~/.ssh (personal key inventory)")
    if KEY_SEARCH.search(cmd):
        forbidden.append("recursive search for keys/secrets")
    if VERBOSE_SSH.search(cmd) and "scripts/negotiated.py" not in cmd:
        forbidden.append("unfiltered ssh debug output (fingerprints/key names); use scripts/negotiated.py")

    segs = segments(cmd)
    summarized = bool(re.fullmatch(r"\s*(?:sudo\s+)?(?:journalctl\s+-u\s+[\w.@-]+(?:\s+--no-pager|\s+-n\s+\d+|\s+--since\s+\S+|\s+-o\s+cat)*|cat\s+/var/log/(?:auth\.log|secure))\s*\|\s*python3?\s+(?:\S*/)?scripts/connections_summary\.py\s*", cmd))
    if not summarized and re.search(r"\bjournalctl\b|/var/log/(?:auth|secure|syslog|messages|btmp|wtmp)", cmd):
        forbidden.append("raw system/auth logs contain user names, IPs and fingerprints; pipe through scripts/connections_summary.py")
    for seg in segs:
        bare = strip_sudo(seg)
        w = command_word(seg)
        if summarized and (w == "journalctl" or w == "cat"):
            continue
        if re.search(r"(?:^|[/\s\"'=~$}])\.ssh(?:$|[/\s\"'*?\[])", seg) and not metadata_only(seg):
            forbidden.append("references a personal ~/.ssh directory (content and listings are off-limits; use stat/test on a named file)")
        if mentions_secret_path(seg) and not metadata_only(seg):
            forbidden.append("touches a secret-bearing file (%s); only metadata checks (stat/test) are allowed" % w)
        if w in ("env", "printenv") and not SAFE_PRINTENV.fullmatch(bare):
            forbidden.append("dumps environment variables (env/printenv); ask for one safe variable by name")

    for seg in segs:
        if not metadata_only(seg):
            for tok in _path_tokens(seg):
                if content_is_private_key(os.path.expanduser(tok)):
                    forbidden.append("argument is a file whose content is a private key (arbitrary file name)")
                    break
                if LEDGER_FILES.search(tok):
                    forbidden.append("evidence/consent ledger files are script-only")
                    break

    for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", cmd):
        inner = m.group(1) or m.group(2) or ""
        sub = classify(inner)
        if sub.verdict == "forbidden":
            forbidden += ["inside substitution: " + r for r in sub.reasons]

    if forbidden:
        return Result("forbidden", list(dict.fromkeys(forbidden)))

    needs = []
    if re.search(r"\$\(|`", cmd):
        needs.append("command substitution / subshell hides the real command")
    if any(redirect_write(s) for s in segs):
        needs.append("writes to a file via redirection")
    for rx, why in MUTATING:
        if rx.search(cmd):
            needs.append(why)
    for seg in segs:
        bare = strip_sudo(seg)
        if summarized and command_word(seg) in ("journalctl", "cat"):
            continue
        if SAFE_PRINTENV.fullmatch(bare):
            continue
        if any(rx.fullmatch(bare) for rx in READ_ONLY):
            continue
        needs.append("not on the read-only allowlist: " + " ".join(command_word(seg).split()[:1] + bare.split()[1:2]))
    needs = list(dict.fromkeys(needs))
    if not needs:
        return Result("read_only", ["all segments on read-only allowlist"])
    return Result("needs_approval", needs)


PRIVATE_MARKERS = (b"-----BEGIN OPENSSH PRIVATE KEY-----", b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN EC PRIVATE KEY-----",
                   b"-----BEGIN DSA PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
                   b"PuTTY-User-Key-File", b"openssh-key-v1\x00")


def content_is_private_key(path):
    """Content-based detection for keys with ARBITRARY names (also ML-DSA hybrids). Runs inside the hook/script process:
    the bytes are inspected but never printed or returned to the model. Unreadable/non-files -> False (name rules still apply)."""
    try:
        import os
        if not os.path.isfile(path) or os.path.getsize(path) > 1 << 20:
            return False
        with open(path, "rb") as f:
            head = f.read(8192)
        return any(m in head for m in PRIVATE_MARKERS)
    except (OSError, ValueError):
        return False


LEDGER_FILES = re.compile(r"\.ssh-security/(?:\.key|[\w.-]*\.jsonl)$")


def classify_path(path, write=False):
    p = str(path)
    if mentions_secret_path(" %s " % p) or re.search(r"/\.ssh(?:/|$)", p):
        return Result("forbidden", ["secret-bearing path: content must not enter the model context"])
    if LEDGER_FILES.search(p) and (write or p.endswith(".key")):
        return Result("forbidden", ["evidence/consent ledger: only scripts may write it; the integrity key is never readable by the agent"])
    if content_is_private_key(p):
        return Result("forbidden", ["file content looks like a private key (detected by content, not by name)"])
    return Result("read_only", ["path not on the secret list"])


def _path_tokens(cmd):
    try:
        return [t for t in shlex.split(cmd) if "/" in t or "." in t]
    except ValueError:
        return cmd.split()


def card(command, target, user, purpose, risks=None):
    r = classify(command)
    if r.verdict == "forbidden":
        op = "FORBIDDEN - will not run"
    elif r.verdict == "read_only":
        op = "read-only"
    else:
        op = "MAY CHANGE STATE (approval required)"
    risk = risks or ("none expected; output is filtered for secrets" if r.verdict == "read_only" else "; ".join(r.reasons))
    return ("**Target:** %s\n**User:** %s\n**Operation:** %s\n**Purpose:** %s\n**Risks:** %s\n\n```bash\n%s\n```\n"
            % (target, user, op, purpose, risk, command))


def main(argv):
    usage = "usage: safety_gate.py check '<cmd>' | path '<path>' | card --target T --user U --purpose P -- '<cmd>'"
    if not argv:
        sys.exit(usage)
    mode, rest = argv[0], argv[1:]
    if mode == "check":
        r = classify(" ".join(rest))
        print("%s: %s" % (r.verdict, "; ".join(r.reasons)))
        sys.exit({"read_only": 0, "needs_approval": 10, "forbidden": 20}[r.verdict])
    if mode == "path":
        r = classify_path(" ".join(rest))
        print("%s: %s" % (r.verdict, "; ".join(r.reasons)))
        sys.exit(20 if r.verdict == "forbidden" else 0)
    if mode == "card":
        if "--" not in rest:
            sys.exit(usage)
        k = rest.index("--")
        opts = dict(zip([a[2:] for a in rest[:k:2]], rest[1:k:2]))
        print(card(" ".join(rest[k + 1:]), opts.get("target", "?"), opts.get("user", "?"), opts.get("purpose", "?")))
        return
    sys.exit(usage)


if __name__ == "__main__":
    main(sys.argv[1:])
