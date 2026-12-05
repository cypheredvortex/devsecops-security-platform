# Kubernetes hardening

- **Cluster:** single-node K3s v1.34.9+k3s1, SQLite datastore.
- **Benchmark:** kube-bench 0.17.0, profile `k3s-cis-1.11`. This profile predates Kubernetes 1.34, so treat results
  as indicative. **This is not a CIS compliance statement**, and not a production assessment.
- **Method:** `audit.sh before` on a default install, apply `cluster.sh start-hardened` and `bootstrap-k8s.sh`,
  `audit.sh after`. K3s runs here without systemd, so the audit's `journalctl` calls are served from
  `/var/log/k3s.log`. The VM lacks `CAP_SYS_RESOURCE`; containerd's `restrict_oom_score_adj` was enabled before
  the baseline too.

## Results (132 checks)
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

**5.1.6 (PASS → WARN) is not a real regression.** In both runs the same two system pods (CoreDNS,
local-path-provisioner) mount API tokens, which they need. The application pod is compliant. The verdict apparently
changed because a compliant pod now appears first in the check output (inferred from the output, not from tool source).

## Initial failures and remediation
| Check | Risk | Component | Applicable | Action | Result |
|---|---|---|---|---|---|
| 1.2.26 `--etcd-cafile` | Unauthenticated datastore traffic | API server | No: SQLite, no etcd | none | still FAIL |
| 1.2.30 token expiry extension | Stolen tokens live longer | API server | Yes | flag set to `false` | PASS |
| 4.2.4 read-only kubelet port | Unauthenticated information leak | Kubelet | Yes | `read-only-port=0` | PASS |

## Other measures applied
| Measure | Risk addressed | Where | Verified by |
|---|---|---|---|
| API audit logging and policy | No forensic trail | `audit-policy.yaml` | exec events present in the log |
| Secrets encryption (AES-CBC) | Plaintext secrets in the datastore | `k3s-hardened.yaml` | stored value starts `k8s:enc:aescbc` |
| Pod Security: `restricted` on the app namespace, `baseline` default (kube-system exempt) | Privileged pods | `admission.yaml`, `namespace.yaml` | privileged pod refused |
| Digest-pinned image allow-list | Unapproved images | `image-policy.yaml` | foreign image and mutable tag refused |
| Least-privilege RBAC, no token mounted | Lateral movement | `rbac.yaml` | `auth can-i`, token file absent |
| Non-root, read-only root, all capabilities dropped, seccomp, limits | Container escape, tampering | `20-deployment.yaml` | checked inside the pod |
| Default-deny NetworkPolicy | Lateral movement, exfiltration | `policies.yaml` | allowed client connects; others blocked |
| Kubelet: protect kernel defaults, TLS ciphers, PID limit, seccomp default | Node tampering, exhaustion | `k3s-hardened.yaml` | audit |

## Remaining findings
| Checks | State | Classification |
|---|---|---|
| 1.1.1–1.1.8, 1.1.12, 4.1.1, 4.1.2, 4.1.9, 4.1.10, 4.2.7 | INFO | Not scored by the K3s profile: no static pod files or separate kubelet service; K3s manages the hostname flag |
| 1.2.26, 1.1.11, 2.1–2.7 | FAIL / WARN | Not applicable: no etcd |
| 1.2.3, 1.2.9, 1.2.11 | WARN | Not applied. DenyServiceExternalIPs and EventRateLimit are possible improvements; AlwaysPullImages is advised against by K3s for offline nodes |
| 3.1.1–3.1.3, 3.2.2 | WARN | Needs human judgement (user authentication, audit policy coverage); no external identity provider here |
| 4.2.12 | WARN | Cipher list is set; the check is manual |
| 5.1.6–5.1.13, 5.2.x, 5.3.x, 5.4.x, 5.5.1, 5.6.x | WARN | Manual checks that kube-bench does not decide. See below |

Section 5 stays WARN even where a control exists. Partly addressed: 5.2.x (Pod Security), 5.3.1, 5.6.1–5.6.4.
**Open:** NetworkPolicies exist only in `devsecops` (5.3.2), secrets are passed as an environment variable (5.4.1),
no external secret store (5.4.2), no signature-based provenance (5.5.1). 5.1.7–5.1.13 were not reviewed one by one.

## Not evaluated
Multi-node and high-availability settings, etcd, cloud provider controls, host operating system hardening.

## Remaining risks
Kubernetes Secrets are only base64 to anyone allowed to read them through the API. The encryption key sits on the
same disk as the datastore. kube-system is exempt from Pod Security. Admin access uses the K3s kubeconfig
(`system:masters`).

Evidence: `reports/cis-audit/`, `reports/kubernetes/`.
