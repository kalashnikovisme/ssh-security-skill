# quantum-strict: policy, exceptions, isolation, transports, matrix

Sources checked 2026-12-04 (re-verify every run; newer releases may exist): OpenSSH 10.6 release notes (https://www.openssh.org/txt/release-10.6), 10.6p2 (https://www.openssh.org/txt/release-10.6p2), https://www.openssh.com/releasenotes.html, NIST FIPS 203/204/205 (https://csrc.nist.gov/pubs/fips/203/final, `/204/final`, `/205/final`). The machine-readable policy is `data/algorithms.json`; `scripts/policy_engine.py` is the only decision engine. Docs must agree with it; `tests/test_quantum_strict.py` checks it.

## 1. Threat model (owner policy, not a claim about today's attacks)

The adversary can break classical asymmetric cryptography (Shor): Ed25519, Ed448, RSA of any size, ECDSA, ECDH, X25519, X448, classical DH, DSA. None of them counts as protection on its own. Do not argue the model and do not weaken it because no such computer is publicly known. Ordinary weaknesses (CVEs, implementation bugs, unsafe configs) are checked too.

What the adversary can do if classical asymmetric cryptography is fully compromised (cover all of it in every report): decrypt recorded traffic when the KEX is classical; impersonate a server (host signature); impersonate a user (user signature); forge certificates (CA signature); run active man-in-the-middle and force downgrade when classical algorithms are still accepted; reach infrastructure through bypass paths (extra sshd, IPv6, CI, backups, provider console, VPN without PQ).

## 2. Facts to keep apart (do not conflate)

experimental build, algorithm shipped in an official release, enabled by default, standardized primitive, standardized SSH wire format, supported by one build, proven to work in this infrastructure. Example (2026-12-04): ML-DSA is a NIST primitive (FIPS 204); `ssh-mldsa44-ed25519` is in official OpenSSH 10.6 (not default, no SSH RFC) and usable as CA algorithm in 10.6p2; `mlkem768x25519-sha256` is the ML-KEM hybrid KEX (IETF draft wire format); `sntrup761x25519-sha512` is a non-NIST hybrid (prefer ML-KEM when the software supports it; non-NIST is not itself a vulnerability).

Hybrid rule: acceptable only if the construction stays secure when the classical half is fully broken (both components must verify). Never decide by substrings in the name. Unknown name: UNKNOWN.

## 3. Verification (what counts as evidence)

- Negotiated, not supported: `python3 scripts/negotiated.py --dest <alias>` reports KEX, host signature, every authentication stage with the signature algorithm actually PERFORMED (`sign_and_send_pubkey: signing using ...`), ciphers/MACs of BOTH directions, final result, certificate presence. Only the client's stderr diagnostics are parsed (remote stdout, banners and MOTD are untrusted; duplicated diagnostics = conflict = UNKNOWN); `ssh` exit status must be 0; ProxyJump/ProxyCommand hops are reported as unproven. It always forces `ControlMaster=no ControlPath=none`, so an existing classical master is never reused; `mux_reused: True` makes the result UNKNOWN.
- `Authentication succeeded (publickey)` proves a method, not an algorithm. No algorithm proof means UNKNOWN.
- Effective configuration with `Include`, `Match`, the actual user and client (`sshd -T -C user=...` and `ssh -G`, through `output_filter.py`).
- Running binary equals the verified one (process executable path and version of the running process, not just the installed package).
- Offered lists on both sides: any classical algorithm still offered is a fallback (FAIL).
- Evidence comes from COLLECTORS, never from JSON the agent writes: `python3 scripts/evidence.py collect-connection --store .ssh-security --server <alias> --dest <ssh-alias>` (also `collect-client`, `collect-sshd`, `collect-listeners`, `collect-software`, `collect-measures`, `collect-cert-ca`), then `python3 scripts/policy_engine.py evaluate-store --store .ssh-security --server <alias>`. `policy_engine.py evaluate FILE.json` is for inspection only: hand-written JSON is UNVERIFIED and can never produce PASS.
- User statements (recovery access, other paths such as VPN/consoles, firewall review, environment, "no classical fallback in the runner", monitoring) are a separate category: `consent.py grant attest ...` typed by the human. Report them as "user-confirmed", never as "verified".
- Exceptions: draft the exception file (algorithm, server, service, environment, access path, operations, expiry, reason, risk assessment, removal plan), then ask the user to run `consent.py grant exception --file ...` (and `grant decline --measure M` once PER measure they refuse, `grant public` for public availability). Never write `approved_by_user`, `approval_quote` or `declined_confirmed` yourself: the engine ignores them.
- Before a state-changing command: `python3 scripts/workflow_gate.py check --server <alias> -- <command>` (or the hook does it for you when `SSH_SECURITY_*` is set). Exit 0 only when allowed; 10 = something is missing; 20 = denied.

## 4. Statuses

PASS (proven), FAIL, UNKNOWN (no evidence), BLOCKED (operation forbidden or required conditions missing), APPROVED_EXCEPTION (explicit scoped exception with compensating measures; not PASS), PARTIAL (core PQ checks pass, others fail), NOT_APPLICABLE (with justification). Always show **security status** and **operational status** (ALLOWED / ALLOWED_BY_OWNER_EXCEPTION / BLOCKED_FOR_NEW_OPERATIONS) separately. Stale or unreachable sources can never yield PASS.

## 5. Exceptions

Exception record fields: `algorithm`, `scope {server, environment, connection}`, `approved_by_user`, `approval_quote` (the user's words), `approved_on`, `expires` (max 90 days), `removal_plan`, `compensating` (all of: `no_public_exposure`, `internal_bind_only`, `least_privilege_user`, `forwarding_disabled`, `monitoring`; each `true` or `{declined_confirmed: true}` after a separate explicit refusal), `public_exposure` + `public_exposure_approved` (separate approval). The engine returns: other scope = not applicable, no approval = FAIL, missing measure = FAIL, expired = BLOCKED (new operations only; never cut access automatically, ask for re-review).

Not accepted as permission: backward compatibility, old client, Kamal/Net::SSH limits, GitHub Actions, "keep deploys working", no ready instructions, cloud console need, no time, existing config, earlier success, earlier agent decisions, general migration consent, "not practically broken".

Not post-quantum authentication, even though useful: classical WireGuard, FIDO keys with classical algorithms, short-lived classical certificates, IP allowlists, MFA. A VPN/tunnel with PQ mechanisms or extra symmetric secrets is assessed separately: its architecture, authentication, key management and fit to the model.

## 6. Isolation menu (propose, then apply only with separate approval per measure)

Loopback or private-interface bind; close public ports; IPv4 **and** IPv6 firewall; source allowlist; private networks; PQ tunnel; hardened bastion; isolated self-hosted CI runner; dedicated service users; least privilege; no root; `ForceCommand`/`command=` restriction; `AllowTcpForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`, `PermitTTY no`; per-integration credentials; short credential lifetime; connection monitoring; protection from other local users, containers and processes (loopback alone does not isolate from them: use a Unix socket with permissions, separate network namespace, or `AllowUsers`/`Match Address`). If a measure is impossible, say why and research the next best.

## 7. Legacy tools: Kamal, Net::SSH, SSHKit, Capistrano, Ansible, GitHub Actions, git, scp/sftp/rsync, backups, dumps, staging, ephemeral hosts

Order: (1) native PQ support proven by a test; (2) external PQ transport: `CI / local machine -> quantum-secure OpenSSH -> isolated internal SSH -> Kamal / Net::SSH`; (3) BLOCKED. The external channel must have PQ KEX, PQ server authentication, PQ client authentication, a strong cipher, strict host verification and no classical fallback. The inner classical SSH exists only as an approved exception: internal interface only, no public port, unreachable by other routes, only trusted contexts, minimal rights. Non-compliant: tunnel authenticated with Ed25519 only; inner SSH also public; CI falling back to classical when PQ is missing; an optional switch such as `SSH_PQ_TUNNEL=1` where absence means classical (the transport must be mandatory and its absence must abort). Deployment through a PQ channel while dumps/backups use classical SSH: the infrastructure does not get PASS. Ephemeral staging hosts are created from a hardened image with PQ host keys; the PQ host key is delivered over an independent trusted channel (never trust-on-first-use).

## 8. Software

Check OpenSSH currency, CVEs and advisories with distribution backports, crypto library versions, OS support and security updates, package origin and signatures, reboot needs, running process = verified binary. For a newer OpenSSH install it **in parallel** (soft migration, `references/soft-migration.md`); never replace the system sshd without tests, rollback plan and consent; no random forks, unsigned builds or experimental crypto in production without separate research and consent.

## 9. Access paths (all must be listed; one bypass blocks PASS)

Main port; extra sshd instances; systemd socket activation; alternative ports; IPv4 and IPv6; provider and local firewalls; public and private interfaces; VPN; proxies; bastions; port forwards; provider consoles (SSH-based, recovery, control-plane: research the provider's current documentation, assume nothing); CI/CD; backups; data migration; staging; admin automation. Never close the last working access before an independent recovery path is verified by the user and the user agrees (state `BLOCKED` otherwise).

## 10. Examples (placeholders only; adapt after research)

Generate a PQ hybrid key (user does this; nothing is sent to the agent): `ssh-keygen -t ssh-mldsa44-ed25519 -f ~/.ssh/id_pq` (algorithm name verified on OpenSSH 10.6p1 on 2026-12-04; re-check). Server side `sshd_config`: `KexAlgorithms mlkem768x25519-sha256`, `HostKeyAlgorithms ssh-mldsa44-ed25519`, `PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519`, and for certificates `CASignatureAlgorithms` per the release notes (>= 10.6p2 for this algorithm). Always validate with `sshd -t` before reload and test on a parallel port.

- **Ubuntu with old system OpenSSH** (no ML-KEM or no mldsa): soft migration. Build or install a verified newer OpenSSH under a separate prefix, run it on a free port with its own host key, test, move connectors, then retire the old one. See `platforms/ubuntu.md`.
- **Ubuntu with current OpenSSH**: check `ssh -Q kex`/`ssh -Q sig`, effective config, running binary, then restrict algorithms to PQ-safe ones on a parallel sshd first.
- **Arch Linux**: rolling OpenSSH is usually current; verify `ssh -V` and `ssh -Q sig`; same flow. See `platforms/arch-linux.md`.
- **Kamal and Net::SSH**: check `netssh_capabilities.py`; if no PQ support, external transport as in section 7 with an exception for the inner hop; deploy blocked otherwise. See `integrations/kamal.md`, `integrations/net-ssh.md`.
- **GitHub Actions**: a hosted runner whose OpenSSH lacks the algorithms is BLOCKED; use a self-hosted isolated runner with a PQ-capable client, secrets stay in GitHub Secrets (the agent never reads them). See `integrations/github-actions.md`.
- **DigitalOcean**: research the Droplet console's current architecture in the provider's docs; it is a separate path with its own algorithm (see `integrations/connectors.md`); do not assume. An exception for it stays scoped and isolated.
- **Auto-created staging servers**: image with PQ sshd baked in, host key distributed independently, exception for staging never reused for production.
- **Backups and dumps**: same transport rules as deployment; classical backup channel = no PASS for the infrastructure. See `integrations/backups.md`.
- **Legacy SSH inside a protected transport**: exception record, internal bind only, firewall v4 and v6, dedicated user, forwarding off, monitoring, expiry, removal plan; result APPROVED_EXCEPTION.

## 11. Enforcement limits (be honest)

The engine, `negotiated.py`, `safety_gate.py` (forbids disabling host verification and adding classical algorithms on the command line), `report_lint.py` (matrix completeness, no "fully protected" next to a non-PASS row) and `state_store.py` are code, but only protect if the agent routes work through them. The Claude Code hook can be disabled by the user or bypassed by actions outside the hook's matcher; instructions can be ignored by a model. Evidence JSON is only as true as what the agent collected; the engine cannot verify a real server by itself. Live-agent behaviour is not exercised by CI.

- **DigitalOcean Droplet Console (3.1.0)**: dedicated console sshd, time-limited JIT firewall, per-violation exceptions; legacy states are never PASS: see `integrations/digitalocean.md`. DigitalOcean's PQC blog post covers its domains, not SSH, the Droplet Console or its control plane.
