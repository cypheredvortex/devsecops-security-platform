# Gate 2 on GitHub Actions: the base image is blocked

Date: 2026-12-10. Tool: Trivy 0.77.0, vulnerability database by the GitHub run (same database as the workflow).
Image: python:3.12-slim (the Dockerfile default base). Policy: security/policies/policy.json, image CVEs
CRITICAL and HIGH **with a fix** block; unfixed ones warn.

Result: 9 blocking findings, all in the Debian base packages, not in the application. This is the gate doing
its job: nothing is published from this base image until it is updated.

| CVE | Severity | Package | Installed | Fixed in |
|---|---|---|---|---|
| CVE-2026-136270 | HIGH | libc-bin | 2.41-12+deb13u5 | 2.41-12+deb13u6 |
| CVE-2026-136270 | HIGH | libc6 | 2.41-12+deb13u5 | 2.41-12+deb13u6 |
| CVE-2026-107494 | HIGH | libssl3t64 | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |
| CVE-2026-124709 | HIGH | libssl3t64 | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |
| CVE-2026-124851 | HIGH | libzstd1 | 1.5.7+dfsg-1 | 1.5.7+dfsg-1+deb13u1 |
| CVE-2026-107494 | HIGH | openssl | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |
| CVE-2026-124709 | HIGH | openssl | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |
| CVE-2026-107494 | HIGH | openssl-provider-legacy | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |
| CVE-2026-124709 | HIGH | openssl-provider-legacy | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 |

How to clear it, without weakening the policy:
1. Update the base image (rebuild python:3.12-slim, or pull a newer tag), then re-run the pipeline.
2. Or build the local base with docker/base/build-base.sh from a current Ubuntu archive, and record that choice.
3. If a finding is not exploitable here, add a dated exception (maximum 90 days) in
   security/policies/exceptions.json. Do not disable the rule.

The GitHub run that produced this block: Actions run 48572676277, commit 4c76b27. Unit tests and gate 1 passed
in that same run.
