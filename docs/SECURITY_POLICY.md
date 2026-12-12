# Security policy

Machine-readable form: `security/policies/policy.json`. Enforced by `scripts/gate.py` only.

| Source of finding | Blocks | Warns |
|---|---|---|
| Gitleaks (working tree and full history) | every finding | - |
| Trivy secret scan (image) | every finding | - |
| Semgrep (`security/semgrep/rules.yaml`) | every finding | - |
| Dependency CVEs (Trivy) | every reported vulnerability, including unfixed findings | - |
| Image CVEs (Trivy) | every reported vulnerability, including unfixed findings | - |
| Misconfiguration (Trivy) | CRITICAL, HIGH | MEDIUM, LOW |
| pip-audit (sources and image) | every reported Python vulnerability | - |

Trivy must report an OS package inventory and identify the same image as the build in both image reports.

## Verdicts
- `PASS` (exit 0): the next stage can run. Publishing requires both strict gates to pass.
- `BLOCKED` (1): a blocking finding.
- `ERROR` (2): a scanner did not run, failed, or produced a missing, empty, invalid or incomplete report, or an
  exception entry is malformed. Treated exactly like a block. An unknown severity also blocks.

## Degraded mode
`ALLOW_DEGRADED=1` applies only when a Trivy **vulnerability** scan fails. pip-audit then covers Python packages;
The gate prints and records `DEGRADED`, with coverage limited to Python packages. The publish stage
rejects degraded source or image verdicts even if the diagnostic gate returned `PASS`.

## Semgrep rules
Local rules cover CWE-89, 78, 95, 502, 798, 327, 489, 295, 613 and 668. The rules are pinned so results are
reproducible offline. They are a small set; adding `p/python` and `p/flask` from the Semgrep registry is advised.
`security/fixtures/` (deliberately vulnerable) is excluded from the release scan and never built.

## Exceptions
Add to `security/policies/exceptions.json`; every field is required:

    [{"id": "EXC-001", "tool": "trivy-image-vuln", "rule": "CVE-YYYY-NNNNN", "path": "*",
      "reason": "why it is not exploitable here", "approved_by": "name", "expires": "YYYY-MM-DD"}]

Maximum validity 90 days; expired or longer entries are ignored. Review through a merge request by someone other
than the author. No exception is currently active. Scanner errors and plaintext secret findings always block.

## Deployment blocking conditions
Any failed unit test, gate verdict other than PASS, degraded scan coverage, missing approval marker, tag/ID mismatch, missing digest,
mutable image reference, failed rollout or running-digest mismatch. In the cluster, admission rejects any image not
matching `localhost:5000/devsecops-app@sha256:…`.

## What this does not protect against
- The gate, policy and exceptions are read from the commit being tested, so a committer can weaken them. Use
  protected branches with mandatory review, or keep the policy in a separate protected project.
- Admission checks where an image comes from, **not that it passed the gate**. Anyone able to push to the
  unauthenticated local registry and change the Deployment could run an unscanned image. Fix: image signing.
- The deployer cannot read Secrets through the API, but anyone who can create workloads can make one consume them.

## Real finding handled
The first pipeline run blocked on KSV-0056 (HIGH): the deployer role could manage Services. The permission was
removed rather than excepted (`reports/source-scanning/real-finding-KSV-0056-blocked.log`). Current warnings:
KSV-0013 (false positive on the `__IMAGE__` placeholder), KSV-0048 and KSV-0049 (the deployer's required rights),
KSV-0039 (LimitRange advisory).
