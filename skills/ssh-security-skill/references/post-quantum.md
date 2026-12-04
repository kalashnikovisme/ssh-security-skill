# Post-quantum readiness for SSH

> Snapshot reviewed 2026-12-03 from the OpenSSH release notes. **Everything dated below must be re-verified** against the current official sources before use; nothing here is authoritative about the present.

## What matters, in priority order

1. **Hybrid PQ key exchange (confidentiality).** Traffic recorded today can be decrypted later if the KEX is classical-only (harvest-now-decrypt-later). This is the actionable part.
2. **PQ signatures for host/user authentication.** Forging a signature needs a quantum computer at authentication time, not retroactively. Lower urgency; standards and interoperability are immature.
3. **Symmetric crypto.** AES-256 / ChaCha20 are not meaningfully affected by known quantum attacks.

## Status snapshot (verify!)

- Hybrid KEX `mlkem768x25519-sha256` (ML-KEM-768 + X25519) became OpenSSH's default key agreement in a release shipped in 2025; `sntrup761x25519-sha512` had been the earlier default. FIPS 203 standardizes ML-KEM itself; the SSH hybrid wire format is an IETF work item (check its draft/RFC status).
- OpenSSH added warnings when a connection negotiates a non-PQ key agreement (`WarnWeakCrypto`), and later extended this to the server side.
- PQ *signatures*: OpenSSH 10.6 (official release, 2026) ships the hybrid `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519; vendor suffix dropped, keys from earlier experimental builds must be regenerated); 10.6p2 allows it as a CA signature algorithm. Not the default, and the SSH wire format is not an RFC. Source and date: see `references/quantum-strict.md`; re-verify every run. Authentication is PASS only when proven in a real connection.
- Libraries with their own SSH stack (Net::SSH, SSHKit via Net::SSH, Paramiko, Go x/crypto/ssh, libssh, JSch, etc.) follow their own schedules. Read their release notes; use `netssh_capabilities.py` for Net::SSH. A Net::SSH 7.3.x release checked on 2026-12-03 listed no ML-KEM or sntrup KEX, so a server that offers PQ **plus** classical keeps such clients working on classical; a PQ-**only** server breaks them.

## Questions the skill must answer with evidence

| Question | How |
|---|---|
| Does the **server** support PQ KEX? | version + `sshd -T` `kexalgorithms` (filtered) + distro package origin |
| Does the **local client**? | `ssh -V`, `ssh -Q kex` |
| Is PQ actually **used**? | `negotiated.py` shows `kex:` |
| Do **libraries** (Kamal, CI) support it? | `netssh_capabilities.py`, library release notes, test connection |
| Is **fallback** still possible? | server KEX list still has classical algorithms |
| Can we drop Ed25519? | Not yet: no production-ready PQ SSH signature. Under the owner policy Ed25519 is a High finding (not protection against a quantum adversary): plan the replacement, apply compensating controls now, keep Ed25519 only as an acknowledged interim, never as "safe" |

## Migration meaning

- A hybrid is judged by its PQ half. If the PQ half is not NIST-standardized (sntrup761), the target is an ML-KEM hybrid; the classical X25519 half adds nothing against a quantum adversary.
- Enabling PQ KEX on the server while keeping a classical KEX = PQ for capable clients, classical for the rest. Report as **partial**; list the clients left on classical; plan their upgrade; only then consider removing classical KEX (and only with a tested rollback).
- Removing classical KEX is a compatibility-breaking change: gate it with the full test plan.
- Moving host and user authentication to a verified PQ hybrid signature is a **required** migration step under quantum-strict wherever the software supports it; test on a parallel sshd first. Where it is not supported, offer soft migration, never "leave Ed25519".

## Mark as Future / Unknown

SSH standardization status of ML-DSA/SLH-DSA/FN-DSA authentication; PQ certificates; library support timelines. Do not present them as available.
