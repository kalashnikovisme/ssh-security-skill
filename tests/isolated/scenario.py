#!/usr/bin/env python3
"""Runs INSIDE a user+network namespace as namespace-root, with real distinct uids: 1001 enforcer, 1002 agent, 1003 human.
Prints one JSON object {check_name: true|false|detail}. The kernel enforces the permissions: nothing here is mocked."""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
E, A, H = 1001, 1002, 1003
R = {}


def as_uid(uid, fn, *a):
    """Run fn(*a) in a child with ONLY that uid/gid and no supplementary groups; return (ok, value_or_error_name)."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.setgroups([]); os.setgid(uid); os.setuid(uid)
            out = ("ok", fn(*a))
        except BaseException as ex:                      # noqa: B902
            out = ("err", ex.__class__.__name__)
        os.write(w, json.dumps(out, default=str).encode()); os._exit(0)
    os.close(w)
    data = b""
    while True:
        c = os.read(r, 65536)
        if not c:
            break
        data += c
    os.waitpid(pid, 0)
    k, v = json.loads(data.decode())
    return k == "ok", v


def totp(secret_b32, step_off):
    raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    c = int(time.time() // 30) + step_off
    h = __import__("hmac").new(raw, struct.pack(">Q", c), "sha1").digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def main():
    st = tempfile.mkdtemp(prefix="sshsec-iso-"); os.chmod(st, 0o755)
    work = os.path.join(st, "work"); os.makedirs(work)
    os.chown(work, E, E)                                   # the protected target lives in the enforcer's world
    cfg = os.path.join(work, "sshd_config"); cand = os.path.join(work, "candidate"); bak = os.path.join(work, "bak")
    PQ = ("Port 2222\nListenAddress 127.0.0.1\nKexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n"
          "CASignatureAlgorithms ssh-mldsa44-ed25519\nPasswordAuthentication no\nPermitEmptyPasswords no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n"
          "AllowTcpForwarding no\nAllowStreamLocalForwarding no\nGatewayPorts no\nX11Forwarding no\nPermitTunnel no\nHostbasedAuthentication no\nAllowUsers deploy\n")
    open(cfg, "w").write(PQ); open(cand, "w").write(PQ.replace("Port 2222", "Port 2223"))
    for p in (cfg, cand):
        os.chown(p, E, E); os.chmod(p, 0o644)
    # ---- `plan` is a dry run: it must create nothing
    dry = tempfile.mkdtemp(prefix="sshsec-dry-")
    pl = subprocess.run(["bash", os.path.join(REPO, "enforcer", "install.sh"), "plan", "--root", dry, "--skip-system", "--uid-enforcer", str(E), "--gid-enforcer", str(E),
                         "--gid-agent", str(A), "--gid-human", str(H)], capture_output=True, text=True)
    R["plan_mode_changes_nothing"] = pl.returncode == 0 and os.listdir(dry) == [] and "PLAN ONLY" in pl.stdout
    # ---- install (rehearsal layout, numeric ids, no system changes)
    inst = subprocess.run(["bash", os.path.join(REPO, "enforcer", "install.sh"), "apply", "--root", st, "--skip-system", "--uid-enforcer", str(E), "--gid-enforcer", str(E),
                           "--gid-agent", str(A), "--gid-human", str(H), "--agent-uid", str(A), "--human-uid", str(H), "--allowed-dir", work],
                          capture_output=True, text=True)
    R["install_ok"] = inst.returncode == 0 or inst.stderr[-300:]
    R["install_shows_totp_once"] = "otpauth://totp/" in inst.stdout
    conf = os.path.join(st, "etc/ssh-security/enforcer.json")
    c = json.load(open(conf)); c["totp_skew_steps"] = 12; json.dump(c, open(conf, "w"))
    secret = open(os.path.join(st, "var/lib/ssh-security/totp.secret")).read().strip()
    # ---- start the daemon as the enforcer uid
    env = dict(os.environ, SSH_SECURITY_ENFORCER_CONF=conf)
    def drop():
        os.setgroups([]); os.setgid(E); os.setuid(E)
    d = subprocess.Popen([sys.executable, os.path.join(st, "opt/ssh-security-enforcer/enforcerd.py")], env=env, preexec_fn=drop, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    asock, hsock = os.path.join(st, "run/ssh-security/agent/enforcer.sock"), os.path.join(st, "run/ssh-security/approve/enforcer.sock")
    for _ in range(100):
        if os.path.exists(asock) and os.path.exists(hsock):
            break
        time.sleep(0.05)
    sys.path.insert(0, os.path.join(REPO, "enforcer"))
    import client
    ag = lambda **q: as_uid(A, client.call, asock, q)
    hu = lambda **q: as_uid(H, client.call, hsock, q)
    step = [0]
    def code():
        step[0] += 1
        return totp(secret, step[0] - 7)                  # a fresh, never used 30 s window each time (skew widened for the rehearsal only)
    try:
        # ---- boundary: files
        store = os.path.join(st, "var/lib/ssh-security")
        R["agent_cannot_list_or_read_store"] = not as_uid(A, os.listdir, store)[0] and not as_uid(A, lambda: open(os.path.join(store, "totp.secret")).read())[0]
        R["agent_cannot_read_integrity_key"] = not as_uid(A, lambda: open(os.path.join(store, "store", ".key")).read())[0]
        R["human_cannot_read_integrity_key_either"] = not as_uid(H, lambda: open(os.path.join(store, "store", ".key")).read())[0]
        R["agent_cannot_edit_enforcer_code"] = not as_uid(A, lambda: open(os.path.join(st, "opt/ssh-security-enforcer/scripts/workflow_gate.py"), "a").write("#"))[0]
        R["agent_cannot_edit_policy_conf"] = not as_uid(A, lambda: open(conf, "a").write(" "))[0]
        R["agent_cannot_write_protected_target"] = not as_uid(A, lambda: open(cfg, "a").write("PermitRootLogin yes\n"))[0]
        # ---- boundary: sockets
        ok, v = as_uid(A, client.call, hsock, {"op": "pending"})
        R["agent_cannot_reach_approve_socket"] = (not ok) and v in ("PermissionError", "ConnectionRefusedError", "FileNotFoundError")
        ok, v = as_uid(H, client.call, asock, {"op": "status"})
        R["human_uid_is_not_an_agent"] = (not ok)
        ok, v = ag(op="approve_operation", request_id="x", code="000000")
        R["agent_cannot_approve_through_its_own_socket"] = ok and v.get("ok") is False and "forbidden" in v.get("error", "")
        ok, v = ag(op="grant_gate", server="server-a", name="independent_access_verified")
        R["agent_cannot_grant_gates"] = ok and v.get("ok") is False
        R["agent_status_ok"] = ag(op="status")[1].get("mode") == "ISOLATED_ENFORCEMENT"
        # ---- the workflow
        R["agent_plan_set"] = ag(op="plan_set", server="server-a", hash="a" * 64)[1].get("ok") is True
        ok, v = ag(op="collect", server="server-a", what="rollback", target=cfg, backup_dir=bak)
        R["rollback_rehearsed_by_enforcer"] = (ok and v.get("ok") is True) or v
        ok, v = ag(op="collect", server="server-a", what="rollback", target="/etc/passwd", backup_dir="/tmp/x")
        R["collect_refuses_paths_outside_allowed_dirs"] = ok and v.get("ok") is False
        cmd = "python3 %s apply --target %s --candidate %s --backup-dir %s --validate-cmd 'true {file}' --reload-cmd true --confirm-file %s --confirm-seconds 2 --execute" % (
            os.path.join(st, "opt/ssh-security-enforcer/scripts/rollback_guard.py"), cfg, cand, bak, os.path.join(work, "confirm"))
        ok, v = ag(op="propose", server="server-a", stage="upgrade", command=cmd, service="sshd")
        rid = v.get("request_id"); R["propose_ok_effects_known"] = bool(rid) and v.get("effects_known") is True and v.get("violations") == []
        R["unknown_command_is_flagged"] = ag(op="propose", server="server-a", stage="upgrade", command="kamal deploy")[1].get("effects_known") is False
        R["not_allowed_before_human_approval"] = ag(op="gate", request_id=rid)[1].get("decision") == "NOT_ALLOWED_YET"
        R["execute_refused_before_approval"] = ag(op="execute", request_id=rid)[1].get("executed") is False
        before = open(cfg).read()
        # human steps; a wrong code and a replayed code are refused
        R["wrong_totp_refused"] = hu(op="bind_node", server="server-a", code="123456")[1].get("ok") is False
        c1 = code(); R["human_binds_node"] = hu(op="bind_node", server="server-a", code=c1)[1].get("ok") is True
        R["replayed_totp_refused"] = hu(op="grant_gate", server="server-a", name="independent_access_verified", code=c1)[1].get("ok") is False
        for g in ("independent_access_verified", "existing_session_preserved", "rollback_plan_prepared"):
            R["human_grants_" + g] = hu(op="grant_gate", server="server-a", name=g, code=code())[1].get("ok") is True
        R["still_not_allowed_without_operation_approval"] = ag(op="gate", request_id=rid)[1].get("decision") == "NOT_ALLOWED_YET"
        R["human_approves_operation"] = hu(op="approve_operation", request_id=rid, code=code())[1].get("ok") is True
        g = ag(op="gate", request_id=rid)[1]
        R["gate_allows_after_all_proofs"] = g.get("decision") == "ALLOWED" and g.get("class") == "transitional" or g
        # TOCTOU: candidate swapped after approval -> approval void
        open(cand, "w").write(PQ.replace("PasswordAuthentication no", "PasswordAuthentication yes")); os.chown(cand, E, E)
        R["swapped_candidate_voids_approval"] = ag(op="gate", request_id=rid)[1].get("decision") == "NOT_ALLOWED_YET"
        open(cand, "w").write(PQ.replace("Port 2222", "Port 2223")); os.chown(cand, E, E)
        ok, v = ag(op="execute", request_id=rid)
        R["enforcer_executes_the_approved_typed_operation"] = ok and v.get("executed") is True and "ROLLED BACK" in v.get("output_tail", "")
        R["target_still_unwritable_by_agent_after_run"] = not as_uid(A, lambda: open(cfg, "a").write("x"))[0] and open(cfg).read() == before
        R["backup_written_by_enforcer_exists"] = os.path.exists(os.path.join(bak, "sshd_config.bak"))
        # an approval is single use: the executed request is gone and re-proposing the same command finds the approval consumed
        R["executed_request_cannot_be_replayed"] = ag(op="execute", request_id=rid)[1].get("ok") is False
        v2 = ag(op="propose", server="server-a", stage="upgrade", command=cmd, service="sshd")[1]
        R["approval_is_single_use"] = ag(op="gate", request_id=v2.get("request_id"))[1].get("decision") == "NOT_ALLOWED_YET"
        # plan change voids the approval
        ag(op="plan_set", server="server-a", hash="b" * 64)
        v3 = ag(op="propose", server="server-a", stage="upgrade", command=cmd, service="sshd")[1]
        R["plan_change_voids_approval"] = ag(op="gate", request_id=v3.get("request_id"))[1].get("decision") == "NOT_ALLOWED_YET"
        R["agent_cannot_make_collector_run_a_command"] = ag(op="collect", server="server-a", what="rollback", target=cfg, backup_dir=bak, validate_cmd="sh -c 'touch %s/pwn' {file}" % work)[0] and not os.path.exists(os.path.join(work, "pwn"))
        open(os.path.join(work, "evil_ssh_config"), "w").write('Match exec "touch %s/pwn2"\n' % work); os.chmod(os.path.join(work, "evil_ssh_config"), 0o644)
        R["match_exec_config_refused"] = ag(op="collect", server="server-a", what="client", dest="h", ssh_config=os.path.join(work, "evil_ssh_config"))[1].get("ok") is False and not os.path.exists(os.path.join(work, "pwn2"))
        # ---- local access to a TCP listener is NOT isolation; a 0600 Unix socket is
        R.update(local_access())
        # ---- uninstall: code/config/sockets go, ledgers stay unless --purge
        d.terminate(); d.wait()
        un = subprocess.run(["bash", os.path.join(REPO, "enforcer", "install.sh"), "uninstall", "--root", st, "--skip-system", "--uid-enforcer", str(E), "--gid-enforcer", str(E),
                             "--gid-agent", str(A), "--gid-human", str(H)], capture_output=True, text=True)
        R["uninstall_removes_code_and_config"] = un.returncode == 0 and not os.path.exists(os.path.join(st, "opt/ssh-security-enforcer")) and not os.path.exists(os.path.join(st, "etc/ssh-security"))
        R["uninstall_keeps_the_audit_trail_without_purge"] = os.path.exists(os.path.join(st, "var/lib/ssh-security/store"))
        subprocess.run(["bash", os.path.join(REPO, "enforcer", "install.sh"), "uninstall", "--purge", "--root", st, "--skip-system", "--uid-enforcer", str(E), "--gid-enforcer", str(E),
                        "--gid-agent", str(A), "--gid-human", str(H)], capture_output=True, text=True)
        R["purge_removes_the_store"] = not os.path.exists(os.path.join(st, "var/lib/ssh-security"))
    finally:
        d.terminate(); d.wait()
        R["daemon_stderr_clean"] = b"Traceback" not in d.stderr.read()
    print("RESULT " + json.dumps(R))


def local_access():
    out = {}
    subprocess.run(["ip", "link", "set", "lo", "up"], capture_output=True)
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5); port = ls.getsockname()[1]
    def tcp():
        socket.create_connection(("127.0.0.1", port), 2).close(); return True
    out["loopback_tcp_IS_reachable_by_another_local_uid"] = as_uid(A, tcp)[0]          # honest finding: localhost is not isolation
    d = tempfile.mkdtemp(); os.chmod(d, 0o755); p = os.path.join(d, "s.sock")
    us = socket.socket(socket.AF_UNIX); us.bind(p); os.chmod(p, 0o600); os.chown(p, E, E); us.listen(5)
    def uconn():
        s = socket.socket(socket.AF_UNIX); s.connect(p); return True
    out["unix_socket_0600_not_reachable_by_another_uid"] = not as_uid(A, uconn)[0]
    out["unix_socket_0600_reachable_by_owner"] = as_uid(E, uconn)[0]
    # a SECOND network namespace cannot see the first one's loopback listener
    code = "import socket,sys\ntry:\n socket.create_connection(('127.0.0.1',%d),2); print('REACHED')\nexcept OSError as e: print('BLOCKED')" % port
    r = subprocess.run(["unshare", "--net", sys.executable, "-c", code], capture_output=True, text=True)
    out["other_network_namespace_cannot_reach_loopback_listener"] = "BLOCKED" in r.stdout
    return out


if __name__ == "__main__":
    main()
