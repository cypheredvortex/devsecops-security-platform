# Testing

The table describes the original lab run from commit `6bb3057bbc06` on 2026-12-05. See the
[delivery audit](LIVRAISON.md) for results from the updated launch and security gates.

| Area | Command | Expected | Observed | Evidence in `reports/` |
|---|---|---|---|---|
| Application | `stage-test.sh` | all pass | 16/16 | `pipeline/app-tests.xml` |
| Gate logic, including fail-closed | same | all pass | 18/18 | `pipeline/gate-tests.xml` |
| Semgrep control | `test-scanners.sh` | detects fixture | 10 findings | `source-scanning/scanner-controls/` |
| Gitleaks control | same | detects fictitious keys | 2 findings | same |
| pip-audit control | same | detects old packages | 22 findings | same |
| Trivy misconfiguration control | same | detects bad Dockerfile | 6 findings | same |
| Trivy CVE control | same | detects CVEs | **UNVERIFIED** (no database) | `trivy-vuln.log` |
| Accepted commit | `git push` | deployed by digest | succeeded (DEGRADED) | `pipeline/` |
| Rejected: secret | `demo-reject.sh` | gitleaks blocks, no build | as expected, deployment unchanged | `source-scanning/rejected-commits/` |
| Rejected: vulnerable code | same | semgrep blocks | as expected | same |
| Rejected: vulnerable dependency | same | audit blocks | as expected (pip-audit) | same |
| Rejected image | `demo-reject-image.sh` | gate 2 blocks, publish refuses | 3 blocking findings, not published | `image-scanning/rejected-image/` |
| Registry | `docker pull <ref>` | same digest and commit label | as expected | `pipeline/image.ref` |
| Workload and controls | `test-k8s.sh` | all pass | 20/20 | `kubernetes/tests.log` |
| CIS audit | `audit.sh` | fewer failures and warnings | 64/3/51 → 77/1/40 | `cis-audit/` |
| Runtime detection | `test-falco.sh` | 7 alerts, quiet baseline | as expected; alerts carry the pod UID | `runtime-detection/` |

**Regression:** `test-k8s.sh` ran again after the last hardening change and includes register, login and profile.

## Defects the testing found and that were fixed
- Deployer role could manage Services (blocked by gate 1).
- Image inventory script crashed; gate 2 returned ERROR instead of passing.
- The CI hook could check out the wrong commit (`GIT_DIR` inherited).
- A Falco test ran a binary that is not in the image.
- Two admission tests passed through Pod Security instead of the image policy.

## Outside the original lab run
The original VM could only reach the Ubuntu base archive and the pip-audit backend. A later
[GitHub Actions run](../reports/image-scanning/base-image-block-github.md) verified Trivy OS vulnerability detection.
The original lab used K3s and a source-built Falco. GitLab CI and the installer on a fresh host remain unverified.
