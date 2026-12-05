| Status | Before | After |
|---|---|---|
| PASS | 64 | 77 |
| FAIL | 3 | 1 |
| WARN | 51 | 40 |
| INFO | 14 | 14 |

| Check | Before | After | Description |
|---|---|---|---|
| 1.2.16 | WARN | PASS | Ensure that the --audit-log-path argument is set (Manual) |
| 1.2.17 | WARN | PASS | Ensure that the --audit-log-maxage argument is set to 30 or as appropriate (Manual) |
| 1.2.18 | WARN | PASS | Ensure that the --audit-log-maxbackup argument is set to 10 or as appropriate (Manual) |
| 1.2.19 | WARN | PASS | Ensure that the --audit-log-maxsize argument is set to 100 or as appropriate (Manual) |
| 1.2.20 | WARN | PASS | Ensure that the --request-timeout argument is set as appropriate (Manual) |
| 1.2.27 | WARN | PASS | Ensure that the --encryption-provider-config argument is set as appropriate (Manual) |
| 1.2.28 | WARN | PASS | Ensure that encryption providers are appropriately configured (Manual) |
| 1.2.30 | FAIL | PASS | Ensure that the --service-account-extend-token-expiration parameter is set to false (Automated) |
| 1.3.1 | WARN | PASS | Ensure that the --terminated-pod-gc-threshold argument is set as appropriate (Manual) |
| 3.2.1 | WARN | PASS | Ensure that a minimal audit policy is created (Manual) |
| 4.2.4 | FAIL | PASS | Verify that if defined, the --read-only-port argument is set to 0 (Automated) |
| 4.2.13 | WARN | PASS | Ensure that a limit is set on pod PIDs (Manual) |
| 4.2.14 | WARN | PASS | Ensure that the --seccomp-default parameter is set to true (Manual) |
| 5.1.5 | WARN | PASS | Ensure that default service accounts are not actively used. (Manual) |
| 5.1.6 | PASS | WARN | Ensure that Service Account Tokens are only mounted where necessary (Manual) |
