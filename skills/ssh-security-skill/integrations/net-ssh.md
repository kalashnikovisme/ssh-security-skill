# Ruby Net::SSH

Net::SSH is a **pure-Ruby SSH implementation**. It does not link OpenSSH. Its algorithm support (`Net::SSH::Transport::Algorithms::ALGORITHMS`) is whatever that gem version implements, and some algorithms need optional gems (for example Ed25519 requires `ed25519` and `bcrypt_pbkdf`; check the gem's own docs).

## Check

- `gem list net-ssh` / `Gemfile.lock` for the version.
- `python3 scripts/netssh_capabilities.py` prints the library's own KEX, host-key, cipher and MAC lists and states whether any ML-KEM/sntrup hybrid is present. Run it in the project's bundle context for the version that is really used (approval: it runs Ruby).
- Release notes / changelog of the gem on the official repository for new algorithms.

## Pitfalls

- Missing optional gems silently remove algorithms (e.g. no Ed25519 host key support), causing "no matching host key type found".
- Old gem + modern server default (hybrid PQ KEX offered first, classical still offered) = works on classical. Old gem + PQ-only server = fails.
- Host-key algorithm negotiation can differ from OpenSSH's preference order; test against the real target.
- Options such as `verify_host_key`, `keys_only`, `non_interactive`, `config` affect behaviour. **Never** set `verify_host_key: :never` as a workaround.

## Test

Connection-level test through the library with a throwaway script that prints only the library version and outcome (never the key). Prefer the project's own tool (Kamal, Capistrano) in staging.
