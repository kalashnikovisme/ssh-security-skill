# Migration strategy

Gradual, reversible, one server at a time. Never one-shot replacement of a working sshd config on production.

## Options (present several when they exist)

| Option | Idea | Pros | Cons |
|---|---|---|---|
| **Soft migration (always listed first, recommended when the installed version lacks what the policy needs)** | Newer OpenSSH next to the old one on a free port; move connectors one by one; replace the old one last (`soft-migration.md`) | Old access stays as fallback; real-environment proof; connector-by-connector | More steps; temporary extra service |
| A. Upgrade in place via distro | Install the distro's updated `openssh-server` | Signed, supported, backports | May lag upstream; changes the main service, so test first on staging/parallel |
| B. New package source | Vendor-signed newer package (official backports/repo) | Newer algorithms | Supply-chain and support questions; verify signatures |
| C. Parallel sshd (separate port/config/keys) | Run a second, newer sshd alongside, restricted | Zero risk to existing access; real-environment test | Extra service to manage and secure; remove after migration |
| D. Config-only hardening | Change algorithms/policy with the current version | No new software | Cannot add what the version lacks |
| E. Compensating architecture | Bastion/VPN/IP allowlist for legacy consumers | Protects what cannot be upgraded | Operational overhead |

"Do nothing" is not an option in this list (SKILL.md 0.6a). Prefer stable, supported solutions with a clear update channel. "Newest at all costs" is not a goal.

## Package provenance (when installing or building)

Prefer official signed packages; verify release signatures and checksums; verify the signing key's trust through an independent channel (user-side); no unverified PPAs or third-party binaries; do not replace system crypto libraries for an experiment; check dependencies and future update availability; for a source build run the upstream tests. Downloads and installs are state changes: approval required, and show the exact commands.

## Staged plan (example: classical Ed25519 to hybrid PQ KEX, then evaluate PQ auth)

1. Research current status (post-quantum.md); record sources and dates.
2. Check support: local client, server, libraries (`netssh_capabilities.py`, `ssh -Q kex`).
3. Build and confirm the dependency map.
4. Choose the option; write `templates/migration-plan.md`, `test-plan.md`, `rollback-plan.md`.
5. Prepare the test sshd (approval): `references/testing.md`.
6. If a new user key is needed: **user-only** generation/registration (`user-key-operations.md`).
7. Verify new connection and negotiated algorithms; negative tests including **no classical fallback on the test service**.
8. Verify integrations and backups on test data.
9. Report which components are not ready; decide to keep compensating controls or to wait.
10. Get production approval (server, commands, stage).
11. Apply in stages: add new capability first (additive), verify, only then restrict (subtractive) after a soak period.
12. Re-verify infrastructure and report.

## Additive before subtractive

Add the new algorithm/method alongside the old; verify every integration; then remove the old one in a separate, separately approved step. If old methods must remain, state that the migration is **partial** and list the compensating controls.

## Do not

Disable the only working port or auth method; remove root login before alternative admin access is proven; claim full protection while a classical fallback remains; migrate several servers on one approval.

## DigitalOcean Droplets

Before any sshd, firewall or `droplet-agent` change on a Droplet, load `integrations/digitalocean.md` (migration flow in section 5). The Web Console path is planned, consented and tested **before** legacy SSH is touched; the Recovery Console is checked separately by the user with an OS login.
