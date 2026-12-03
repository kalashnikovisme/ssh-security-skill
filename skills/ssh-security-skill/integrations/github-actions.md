# GitHub Actions / CI/CD

- Inspect workflow files under `.github/workflows` for **how** SSH is used (actions, `ssh`/`scp`/`rsync` steps, host-key handling) without reading any secret values.
- The SSH client is the runner image's OpenSSH (or an action's bundled client): record its version from a test workflow that prints `ssh -V` and `ssh -Q kex`. Runner images change over time.
- Check how host keys are pinned (known_hosts provided as a repository variable/secret by the user; do not read it). Never recommend `StrictHostKeyChecking=no`; recommend pinning the host key.
- Prefer short-lived credentials (OIDC to a bastion/CA issuing short-lived SSH certificates) over long-lived keys; deploy keys limited to one purpose; restrict by `from=` and `command=` options on the server side (user-managed).
- Test on a **throwaway target** with a synthetic key in a test workflow; never print secrets; mask values.
- Pin third-party actions by commit SHA where possible; review before use.
