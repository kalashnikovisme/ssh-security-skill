# User-only key operations

The agent never generates, reads, installs, compares or revokes user keys. Give the user exact steps, wait for "done", then verify only through the client's allowlisted result (`scripts/negotiated.py`). Run these **yourself, outside the agent-controlled terminal** (a separate terminal window you control). Never paste key material, fingerprints, passphrases or passwords into the chat.

Commands depend on the algorithm and installed OpenSSH; check `ssh -Q key` and `ssh-keygen` help on your version first, and the current recommendation in `references/post-quantum.md`.

## 1. Generate a new key (user, own terminal)

```bash
# Example only. Choose the type from the plan. Set a strong passphrase when prompted.
ssh-keygen -t ed25519 -a 100 -f ~/.ssh/id_example_new -C "purpose-label"
# Hardware-backed (FIDO2), if the plan calls for it and your key supports it:
# ssh-keygen -t ed25519-sk -O resident -O verify-required -f ~/.ssh/id_example_sk
```

Use a purpose label in `-C`, not your name/email. Keep the old key until the new one is verified.

## 2. Register the public key on the test server (user)

Use whatever mechanism you already trust (provider console, existing session, config management). On a dedicated test sshd, point `AuthorizedKeysFile` at a separate file so production authorization is untouched. The agent does not see the key.

## 3. Verify (agent, safely)

The agent runs `python3 scripts/negotiated.py --dest <alias> --ssh-config <your-config>`, where the alias in your own SSH config selects the new key with `IdentityFile` and `IdentitiesOnly yes`. Only algorithm names and `authenticated / auth_denied` come back.

## 4. Compare fingerprints (user)

If a fingerprint must be checked (e.g. a new host key), compare it yourself on both sides through an out-of-band channel. Do not send it to the agent.

## 5. Revoke an old key (user, last)

Only after fallback access and all integrations are verified with the new key: remove the old key's line from `authorized_keys` yourself, keep a backup, and test a fresh login. Rotate any automation secret that used the old key.

## 6. Passphrases and agents

Type passphrases only at your own `ssh-add`/`ssh` prompt. Do not run `ssh-add -l` in the agent's terminal.
