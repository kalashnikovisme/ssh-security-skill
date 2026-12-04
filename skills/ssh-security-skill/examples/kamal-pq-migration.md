# Example: moving a production server to hybrid post-quantum key exchange without breaking Kamal

Fictional infrastructure: `server-a` (192.0.2.10, app.example.com), Ubuntu LTS, deploys with Kamal 2 from a laptop and from CI. All values are made up.

**User:** "Check my servers and help me move to the most secure modern SSH authentication without breaking the infrastructure."

**1. Intake (no secrets).** The agent asks: aliases, OS, who connects (Kamal from laptop, CI deploy job, nightly backups), whether a staging host exists, and whether the user has console access. It does *not* ask for keys.

**2. Research.** The agent reads OpenSSH release notes and the distro CVE tracker, records source and date, and notes: hybrid ML-KEM KEX is shipped upstream; a PQ hybrid *signature* (`ssh-mldsa44-ed25519`) is in official OpenSSH 10.6 but not default; host and user authentication are therefore checked separately from the KEX. (Statuses are re-verified every run.)

**3. Audit (read-only, cards shown).**
```
Target: server-a   User: root   Operation: read-only
sudo sshd -T | python3 scripts/output_filter.py
```
Findings: server OpenSSH from distro archive, patched via backports (advisory verdict: patched, from the distro fixed version); server offers classical KEX only (High under the quantum-strict policy: classical key exchange and Ed25519 host/user keys are not counted as protection; `compat.py policy` lists them); password auth off; root login `prohibit-password`.

**4. Dependency map.** Kamal 2 -> SSHKit -> **Net::SSH**. `netssh_capabilities.py`: no hybrid PQ KEX. CI job: runner OpenSSH. Backups: OpenSSH client. The user confirms the map.

**5. Compatibility reasoning.** `compat.py check --server-kex mlkem768x25519-sha256,curve25519-sha256 --client laptop=... --client kamal=curve25519-sha256 --require-pq` -> laptop PASS (PQ), Kamal WARNING/FAIL under "PQ required" (classical fallback). Conclusion: enable PQ **additively**; keep classical KEX for now; report as *partial migration*.

**6. Plan.** Option C then A: first a parallel test sshd on a free port, loopback + tunnel, separate config, host keys and authorization file; no autostart. Rollback plan with `rollback_guard.py` dead-man switch. Fallback access: the user verifies provider console.

**7. User-only key work.** The user generates any new user key in their own terminal and registers it on the test sshd file; the agent never sees it. Instructions come from `references/user-key-operations.md`.

**8. Tests on the parallel service.** New method connects and `negotiated.py` shows the PQ KEX; negative test: a client offering only a disabled algorithm is rejected; Kamal read-only `details` against a staging destination PASSes using classical KEX (WARNING: fallback consumer); backup restore of synthetic data PASSes.

**9. Gates.** `state_store.py can-enter server-a upgrade` lists the remaining blockers until all tests, gates and the approval exist.

**10. Production (after explicit approval of exact commands).** Additive change via `rollback_guard.py apply --execute` with a 180 s confirm window; the user confirms from a *new* session; Verify mode repeats the matrix.

**11. Report.** `audit-report.md` with pseudonyms; remaining risks: Kamal on classical KEX; compensating controls: deploys only from allowlisted IPs, dedicated deploy user; next step: upgrade Net::SSH when a release adds hybrid KEX, then retest and consider removing classical KEX.
