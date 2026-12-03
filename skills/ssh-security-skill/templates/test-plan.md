# Test plan: <server-alias>

- **Environment:** isolated / staging / parallel sshd (port: <free port>, loopback or allowlisted)
- **Synthetic data only.** No real keys read by the agent.

| ID | Test | Method | Expected | Status | Notes |
|---|---|---|---|---|---|
| existing_method_connect | | | | NOT TESTED | |
| new_method_connect | | | | NOT TESTED | |
| server_auth | | | | NOT TESTED | |
| kex_negotiated | | | | NOT TESTED | |
| remote_command_exit_codes | | | | NOT TESTED | |
| scp_sftp | | | | NOT TESTED | |
| integrations | | | | NOT TESTED | |
| negative_algorithms | | | | NOT TESTED | |
| negative_auth | | | | NOT TESTED | |
| no_fallback | | | | NOT TESTED | |
| backup_restore | | | | NOT TESTED | |
| fallback_access | | | | NOT TESTED | |
