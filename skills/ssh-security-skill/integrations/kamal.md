# Kamal (1 and 2)

**Client stack:** Kamal drives servers through SSHKit, which uses the Ruby **Net::SSH** library, not the system `ssh` binary. System OpenSSH upgrades and `ssh -Q` output say nothing about what Kamal can negotiate. Verify the Net::SSH version in the bundle (`gem list net-ssh`, `Gemfile.lock`) and its table (`python3 scripts/netssh_capabilities.py`, run inside the project's bundle environment: `bundle exec`, which needs approval since it executes project code).

## What to learn (safe)

Read `config/deploy*.yml` structure only: `servers`, `ssh:` options (`user`, `port`, `proxy`/`proxy_command`, `keys`, `keys_only`, `config`, `log_level`), destinations. **Never read** `.kamal/secrets*`, `key_data`, registry credentials, or env secrets. Ask the user where keys come from (file, agent, 1Password/agent socket), without inspecting them.

## Risks for migrations

- A PQ-only or Ed25519-less server policy can break Kamal if Net::SSH lacks the algorithm. A server that offers PQ **and** classical works but Kamal stays on classical; report as WARNING (fallback consumer).
- `ssh` options in `deploy.yml` (`keys_only`, specific `keys`) interact with `IdentitiesOnly`; changing the key type means the user regenerates/registers keys themselves.
- Proxy/bastion settings: test through the bastion path.
- Kamal runs many parallel SSH connections: `MaxStartups`, `MaxSessions`, `PerSourcePenalties` rate limits can break deploys. Check and test.
- Kamal bootstraps Docker, runs `kamal-proxy`, uses `docker` over SSH: forwarding/`PermitOpen` hardening affects it.

## Safe testing ladder (each step on a test target first)

1. Library capability: `netssh_capabilities.py`; `compat.py check` against the proposed server KEX.
2. Connection-only: `negotiated.py` with an alias that mirrors Kamal's `ssh:` options (user, port, proxy, key selection through the user's own SSH config).
3. Read-only Kamal command against a **test** destination (approval required): e.g. `kamal details -d staging`, `kamal app version`. These connect and run read-only remote commands; they still count as needing approval in `safety_gate.py`.
4. Dry run where available. A dry run is not proof of a real deploy.
5. Real deploy to staging: separate approval. Real production deploy: separate approval again.

`kamal config` may print resolved values: have the user run it and share only the SSH-related, non-secret keys.

## Matrix row template

`Kamal <version> | SSHKit <v> / Net::SSH <v> | via deploy.yml ssh: block, key via user's agent/file (not inspected) | KEX/host key/cipher/MAC from netssh_capabilities.py | PQ not supported? fallback needed? rate limits? | test: ladder above | result | change: upgrade Net::SSH / keep classical KEX on deploy endpoint / bastion`.

## Compensating controls if Kamal cannot yet use the new algorithms

Dedicated deploy user with limited rights, separate sshd endpoint/port for deploys limited to the CI/operator IPs or VPN, bastion with PQ on the outer hop, independent second factor for human admin access.
