# Open items and honest limits (release 3.0.0)

Status: DONE, NOT_RUN, BLOCKED (needs the owner), LIMIT.

| Item | Status | Detail |
|---|---|---|
| Real GitHub Actions run | BLOCKED | Needs a throw-away repository owned by the owner (private repo, free runner minutes, no secrets). Plan: create `ssh-sec-ci-test` private repo, push this tree, run `integration.yml` via workflow_dispatch, delete the repo. Awaiting consent |
| Install of the enforcer on the real machine (users, groups, systemd) | BLOCKED | Needs root and the owner's decision. Rehearsed rootless with real distinct uids (`tests/isolated`); the systemd unit was NOT started on a real host |
| Live Claude Code / Codex behaviour | NOT_RUN | Hook exit-code behaviour is from the docs and unit-tested; Codex hook wiring is not exercised against a live Codex; managed-settings examples are not live-tested |
| OpenSSH advisory data | LIMIT | `data/advisories.json` coverage is `partial` (25 entries read through a summarising fetch tool; older entries and distro fixed versions missing), so no version is ever reported "patched"; a complete read of openssh.com/security.html is needed |
| NSA CNSA 2.0, NIST IR 8547 dates | LIMIT | Primary documents could not be fetched (403 / binary); not cited as facts. CISA/NCSC/FIPS pages were read (`data/guidance.json`) |
| SSH implementation matrix | LIMIT | Net::SSH, SSHKit, Kamal, Capistrano, Ansible PQ status is UNKNOWN (no statement found), not "unsupported"; libssh/Paramiko/Go/PuTTY signature support UNKNOWN. Quotes are near-verbatim (summarising fetch tool) |
| Remote servers | LIMIT | Collectors run locally only; any other alias is UNKNOWN |
| Containers / other network namespaces | LIMIT | Not visible to the collector; tested facts: loopback is reachable by other local uids and by host-network containers; not by default-bridge containers or other netns |
| Unix-domain-socket SSH | LIMIT | counted, not classified |
| Same-user separation | LIMIT | Only ISOLATED_ENFORCEMENT separates; HMAC key, anchor and `/dev/tty` consent are defeatable by a same-user process |
| Independent review | see CHANGELOG 3.0.0 | performed by a separate agent context; its findings and fixes are listed there |

| Mutation survivors (policy_engine, 16) | LIMIT | lines 75, 84, 91, 202, 231, 233, 261, 319, 332, 338, 357, 378, 387, 558 of `policy_engine.py`: message text, duplicate guards; 261/338/387 (decision-adjacent) were NOT individually proven equivalent |
