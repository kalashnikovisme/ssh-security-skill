# Cryptography assessment

Do not hard-code "good lists". Re-check against `references/official-sources.md` each time; `data/algorithms.json` is a labelled starting point, not authority. Keep the evidence classes apart (see official-sources.md).

## Policy lens: quantum-strict (default, SKILL.md 0.6a)

Every algorithm carries `quantum_vulnerable` and `nist_pq_primitive` flags in `data/algorithms.json`. Classical = not protection against a quantum adversary (treated as BROKEN under the owner policy; label it "broken (owner policy)", do not invent a public attack). Run `python3 scripts/compat.py policy --kex <list> --hostkeys <list> --userkeys <list>` and report its findings.

## Layers (assess each separately)

| Layer | Question | Typical findings |
|---|---|---|
| Key exchange (KEX) | Is the session key exchange hybrid-PQ? classical only? any SHA-1 / small-DH? | Classical KEX is exposed to *harvest-now-decrypt-later*; this is the urgent PQ concern. |
| Host authentication | Which host key types are offered? RSA size? `ssh-rsa` (SHA-1)? | Signature forgery needs a quantum computer *at connection time*; lower urgency than KEX. |
| User authentication | Key type, hardware-backed (FIDO2 `sk-`)? certificates? MFA? | Stolen/unprotected keys are a far likelier risk than quantum attacks today. |
| Cipher | AEAD (ChaCha20-Poly1305, AES-GCM)? CBC/3DES? | 256-bit symmetric keys are not meaningfully weakened by known quantum attacks. |
| MAC | ETM variants? SHA-1/MD5? | |

## Supported vs. negotiated vs. fallback

1. What the server offers (`sshd -T`).
2. What each client supports (`ssh -Q`, library tables such as `netssh_capabilities.py`).
3. What is actually negotiated (`negotiated.py`) = first client preference that the server also offers.
4. Fallback: a classical algorithm still offered by the server lets any capable client or attacker-forced downgrade-aware path land on it. Benefit of a new algorithm is real only if the old path is closed (or confined by compensating controls).

## Algorithm notes (verify before relying)

- **Ed25519**: standardized (RFC 8709), widely deployed, fast, strong against classical attackers, but **quantum-vulnerable** and therefore *not counted as protection* under the owner policy (SKILL.md 0.6a). Replace it when a production-ready SSH post-quantum signature exists and all clients/libraries support it; until then it is a High finding with compensating controls and a planned re-check, never a "leave as is, safe" answer.
- **RSA**: acceptable only with SHA-2 signatures (`rsa-sha2-256/512`) and adequate size; `ssh-rsa` as a *signature name* means SHA-1 (deprecated); the key itself may be fine.
- **ECDSA (NIST curves)**: standardized; implementation-sensitive (nonce handling); no advantage over Ed25519 for new keys, but not "broken".
- **DSA**: removed upstream; any use is a finding.
- **ML-KEM (FIPS 203)**: NIST-standardized primitive; SSH hybrid KEX with X25519 is what OpenSSH ships. See `post-quantum.md` for status.
- **ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206 status: check)**: NIST primitives; as **SSH** authentication algorithms they are experimental/non-standard unless an SSH RFC and your OpenSSH release say otherwise. Hybrid composites (e.g. ML-DSA + Ed25519) exist experimentally upstream; verify default/flag status in release notes.
- **FIDO2/sk keys**: protect private key material in hardware; classical.
- Never conclude "broken" from a theoretical paper. Use: practical attack? CVE? vendor advisory?

## Report format per algorithm

`name | layer | class (standardized / implemented-draft / experimental / legacy / broken-in-practice / unknown) | PQ (none/hybrid/pure) | source + date | applicability`.
