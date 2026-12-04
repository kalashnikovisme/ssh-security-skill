# Explaining SSH security to non-technical users

Use this before asking the user to choose anything about cryptography, and whenever you introduce a term. The user may not be an engineer. Never show a bare menu of algorithm names.

## Format for every decision (all parts, in plain language, in the user's language)

1. **What it is**: one sentence plus an everyday analogy.
2. **What it protects you from**, and how likely that threat really is today.
3. **What changes for you**: what you will notice, what could stop working.
4. **Risks and costs**: downtime, compatibility, effort, what you must do yourself.
5. **Maturity**: standardized, widely shipped, or experimental (say so plainly; do not oversell).
6. **My recommendation and why.** Then ask for a go/no-go on the recommended path, not an open question.

Define each term on first use; keep the term in parentheses so the user can search for it. Prefer short paragraphs over tables for the explanation; a small comparison table is fine after the explanation.

## Glossary with analogies (adapt, do not read out verbatim)

- **SSH**: the locked, private tunnel you use to administer a server remotely.
- **Key exchange (KEX)**: how your computer and the server secretly agree on a one-time password for the session, even though someone could be listening. Analogy: two people agreeing on a secret code word while standing in a crowded room.
- **Post-quantum / hybrid key exchange**: the same agreement, but built so that even a future quantum computer cannot unlock a recording made today. "Hybrid" = the old method and the new method used together as insurance against a flaw in the new, young method. Against a quantum computer only the new half protects you; the old half adds nothing. Why it matters now: attackers can record encrypted traffic today and try to open it years later ("harvest now, decrypt later"). This is the most urgent quantum-related issue for SSH.
- **Host key**: the server's passport. Your computer checks it so you do not talk to an impostor. Quantum risk here is lower and later: an impostor would need a quantum computer *at the moment of connecting*.
- **User authentication key** (for example Ed25519): your own key to prove who you are. Key exchange (hides the traffic) and authentication (proves who is who) are separate: a post-quantum key exchange does not help if the server or you still prove identity with Ed25519, because a future quantum computer could forge it, so under your policy it is **not counted as secure**. A post-quantum hybrid signature (`ssh-mldsa44-ed25519`) exists in recent official OpenSSH; the skill checks what your setup really uses and plans the move.
- **Hardware key (FIDO2)**: a physical USB key that holds your secret so malware cannot copy it.
- **Cipher / MAC**: the lock and the tamper seal on the data in transit. Modern ones are fine; old ones (CBC, 3DES, MD5) are the ones to retire.
- **Fallback (downgrade path)**: the old method staying switched on "just in case". It keeps old tools working, but it also means the new protection is not guaranteed for everyone. Say clearly when a migration is *partial*.
- **Algorithm negotiation**: client and server agree on the strongest option both know. "Supported" is not the same as "actually used".
- **Own SSH implementation in tools**: some tools (Kamal, Capistrano, Ansible with some settings) do not use your computer's SSH; they carry their own, which may be older. Updating the server alone does not update them.
- **Experimental / draft / standardized**: experimental = labs only; draft = shipped but the paper standard is unfinished; standardized = formally published and widely trusted.
- **Port change**: moving SSH to another port only reduces log noise; it is not encryption and not a security control.

## Standard explanation of the soft migration (use when the installed OpenSSH is too old)

"Your server's SSH program is too old to offer the strongest protection. The safest way to upgrade is gradual: I put a new, updated SSH door in the same building, on a different door number (port), while the old door stays open so you cannot be locked out. I test the new door. Then we list everyone and every service that uses the old door: you, other servers, GitHub or GitLab deployments, backups and so on. We switch them over one by one and you confirm each works. Only when everything has moved do we retire the old door."

## Pace and tone

Guide step by step. Start by doing the safe next step yourself; tell the user what you are about to do and why in one or two sentences; show the result in plain words with a verdict (fine / needs attention / unknown). Ask a question only when you are blocked and cannot find the answer safely, one question at a time, with a suggested default. Never ask the user to choose between technical options you have not first explained.
