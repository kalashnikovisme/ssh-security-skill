#!/usr/bin/env bash
# ssh-security isolated enforcer: reproducible install / configure / uninstall.
#
#   install.sh plan      [options]   (default) print every action; change NOTHING
#   install.sh apply     [options]   perform them (needs root; use only with the owner's explicit consent)
#   install.sh uninstall [options] [--purge]   remove unit, files, users (store/ledgers only with --purge)
#
# Options (all have safe defaults; the numeric ones exist so the layout can be rehearsed unprivileged in a user namespace):
#   --root DIR         stage everything under DIR instead of / (rehearsal)
#   --skip-system      do not touch users, groups, systemd (rehearsal; implies numeric ids below)
#   --uid-enforcer N --gid-enforcer N --gid-agent N --gid-human N      ids used with --skip-system
#   --agent-uid N --human-uid N   OS users allowed on the agent / approve sockets (default: none -> the daemon refuses everyone)
#   --allowed-dir DIR  (repeatable) directories the agent may name in requests (sshd configs, candidates)
set -euo pipefail
MODE="${1:-plan}"; shift || true
ROOT=""; SKIP=0; UE=""; GE=""; GA=""; GH=""; AUID=""; HUID=""; PURGE=0; ALLOWED=()
while [ $# -gt 0 ]; do case "$1" in
  --root) ROOT="$2"; shift 2;; --skip-system) SKIP=1; shift;;
  --uid-enforcer) UE="$2"; shift 2;; --gid-enforcer) GE="$2"; shift 2;; --gid-agent) GA="$2"; shift 2;; --gid-human) GH="$2"; shift 2;;
  --agent-uid) AUID="$2"; shift 2;; --human-uid) HUID="$2"; shift 2;; --allowed-dir) ALLOWED+=("$2"); shift 2;;
  --purge) PURGE=1; shift;; *) echo "unknown option $1" >&2; exit 2;; esac; done
HERE="$(cd "$(dirname "$0")" && pwd)"; SKILL_SCRIPTS="$HERE/../skills/ssh-security-skill/scripts"
OPT="$ROOT/opt/ssh-security-enforcer"; ETC="$ROOT/etc/ssh-security"; VAR="$ROOT/var/lib/ssh-security"; RUN="$ROOT/run/ssh-security"
UNIT="$ROOT/etc/systemd/system/ssh-security-enforcer.service"
DRY=1; [ "$MODE" = apply ] || [ "$MODE" = uninstall ] && DRY=0
[ "${DRY_RUN:-}" = 1 ] && DRY=1
run() { if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi; }
if [ "$DRY" = 0 ] && [ "$SKIP" = 0 ] && [ "$(id -u)" != 0 ]; then echo "apply/uninstall need root (or use --skip-system for a rehearsal)" >&2; exit 1; fi
if [ "$SKIP" = 1 ]; then : "${UE:?--uid-enforcer}" "${GE:?--gid-enforcer}" "${GA:?--gid-agent}" "${GH:?--gid-human}"; OWN_E="$UE:$GE"; GRP_A="$GA"; GRP_H="$GH"
else OWN_E="sshsec-enforcer:sshsec-enforcer"; GRP_A="sshsec-agent"; GRP_H="sshsec-human"; fi
[ "$MODE" = plan ] && echo "# PLAN ONLY: nothing is changed. Re-run with 'apply' to execute."

if [ "$MODE" = uninstall ]; then
  [ "$SKIP" = 1 ] || { run systemctl disable --now ssh-security-enforcer.service || true; }
  run rm -f "$UNIT"; run rm -rf "$OPT" "$ETC" "$RUN"
  [ "$PURGE" = 1 ] && run rm -rf "$VAR" || echo "# ledgers kept in $VAR (use --purge to delete the audit trail)"
  [ "$SKIP" = 1 ] || { [ "$PURGE" = 1 ] && { run userdel sshsec-enforcer || true; run groupdel sshsec-agent || true; run groupdel sshsec-human || true; } || true; run systemctl daemon-reload || true; }
  exit 0
fi

if [ "$SKIP" = 0 ]; then
  run groupadd --system sshsec-enforcer; run groupadd --system sshsec-agent; run groupadd --system sshsec-human
  run useradd --system --gid sshsec-enforcer --shell /usr/sbin/nologin --home-dir /nonexistent sshsec-enforcer
fi
# code and policy: root-owned, read-only for everybody else (the agent cannot edit what enforces it)
run install -d -m 0755 -o root -g root "$OPT" "$OPT/scripts" "$OPT/scripts/../data" "$ETC"
for f in "$SKILL_SCRIPTS"/*.py; do run install -m 0644 -o root -g root "$f" "$OPT/scripts/$(basename "$f")"; done
run install -m 0644 -o root -g root "$SKILL_SCRIPTS/../data/algorithms.json" "$OPT/data/algorithms.json" 2>/dev/null || run install -D -m 0644 -o root -g root "$SKILL_SCRIPTS/../data/algorithms.json" "$OPT/data/algorithms.json"
run install -m 0644 -o root -g root "$SKILL_SCRIPTS/../data/advisories.json" "$OPT/data/advisories.json"
run install -m 0644 -o root -g root "$SKILL_SCRIPTS/../VERSION" "$OPT/VERSION"
for f in enforcerd.py client.py approve.py; do run install -m 0644 -o root -g root "$HERE/$f" "$OPT/$f"; done
# state: owned by the enforcer, closed to everyone else (ledgers, integrity key, anchors, TOTP secret)
run install -d -m 0700 -o "${OWN_E%%:*}" -g "${OWN_E##*:}" "$VAR"
# sockets live in directories whose group decides who may even reach them
run install -d -m 0755 -o root -g root "$RUN"
run install -d -m 0710 -o "${OWN_E%%:*}" -g "$GRP_A" "$RUN/agent"
run install -d -m 0710 -o "${OWN_E%%:*}" -g "$GRP_H" "$RUN/approve"
AL=""; for d in "${ALLOWED[@]:-}"; do [ -n "$d" ] && AL="$AL\"$d\","; done; AL="[${AL%,}]"
CONF_TMP="$(mktemp)"
cat > "$CONF_TMP" <<JSON
{"store": "/var/lib/ssh-security/store", "skill_scripts": "/opt/ssh-security-enforcer/scripts",
 "agent_socket": "/run/ssh-security/agent/enforcer.sock", "approve_socket": "/run/ssh-security/approve/enforcer.sock",
 "agent_uids": [${AUID:-}], "human_uids": [${HUID:-}], "totp_secret_file": "/var/lib/ssh-security/totp.secret", "allowed_dirs": @AL@}
JSON
[ -n "$ROOT" ] && sed -i "s#\"/#\"$ROOT/#g" "$CONF_TMP"
sed -i "s#@AL@#$AL#" "$CONF_TMP"
run install -m 0644 -o root -g root "$CONF_TMP" "$ETC/enforcer.json"; rm -f "$CONF_TMP"
if [ "$DRY" = 1 ]; then echo "+ (generate TOTP secret into $VAR/totp.secret, mode 0600, owner enforcer; show the otpauth:// URI ONCE on this terminal)"
else
  if [ ! -e "$VAR/totp.secret" ]; then
    python3 - "$VAR/totp.secret" <<'PY'
import base64, os, secrets, sys
raw = secrets.token_bytes(20); b32 = base64.b32encode(raw).decode().rstrip("=")
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, b32.encode() + b"\n"); os.close(fd)
print("Add this to your authenticator app NOW (shown once):\notpauth://totp/ssh-security-enforcer?secret=%s&issuer=ssh-security&period=30&digits=6" % b32)
PY
    chown "${OWN_E%%:*}:${OWN_E##*:}" "$VAR/totp.secret"
  fi
fi
if [ "$SKIP" = 0 ]; then
  cat > "$UNIT.tmp" <<'EOF2'
[Unit]
Description=ssh-security isolated enforcer
After=network.target
[Service]
User=sshsec-enforcer
Group=sshsec-enforcer
ExecStart=/usr/bin/python3 /opt/ssh-security-enforcer/enforcerd.py
Environment=SSH_SECURITY_ANCHOR_DIR=/var/lib/ssh-security/anchors
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/ssh-security /run/ssh-security
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
SystemCallFilter=@system-service
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF2
  run install -m 0644 "$UNIT.tmp" "$UNIT"; rm -f "$UNIT.tmp"
  run systemctl daemon-reload; run systemctl enable --now ssh-security-enforcer.service
  echo "# NEXT (manual, yours): add the AGENT's OS user to group sshsec-agent and YOUR user to sshsec-human; then set agent_uids/human_uids in $ETC/enforcer.json"
fi
