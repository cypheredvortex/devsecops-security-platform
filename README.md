# DevSecOps Security Platform

A small Flask API protected end to end: source and secret scanning, a release gate, image scanning, a digest-pinned
registry, a hardened single-node Kubernetes cluster and Falco runtime detection.

**Read [acceptance status](#acceptance-status) first.** It separates what was run from what was not.

Guide de livraison en français, avec la correspondance exigence → preuve : **[docs/LIVRAISON.md](docs/LIVRAISON.md)**.

## Where it was verified
A cloud Linux VM (Ubuntu 24.04, kernel 6.18, 2 CPU, 8 GB), **not** Windows/WSL. Public container registries,
GitLab.com and `download.falco.org` were blocked there, which led to these deviations:

| Requested | Used | Reason |
|---|---|---|
| Kind | K3s v1.34.9 | Kind's node image needs a registry; K3s ships an offline image bundle |
| GitLab CI + Runner | `.gitlab-ci.yml` (**never executed**) and a local `git push` hook running the same scripts | No GitLab access |
| `python:3.12-slim` | Ubuntu 24.04 base built from the Ubuntu archive | No Docker Hub (the Dockerfile still defaults to the official image, untested) |
| Trivy CVE scanning | `pip-audit` fallback, opt-in and labelled DEGRADED | Trivy's database could not be downloaded |
| Official Falco | Falco 0.45.2 built from source with two VM-specific patches | Package host blocked |

## Components
Python/Flask + SQLite, Docker, Semgrep 1.188.0, Gitleaks 8.24.3, Trivy 0.77.0, pip-audit 2.10.1,
distribution registry 3.0.0, K3s v1.34.9, kube-bench 0.17.0, Falco 0.45.2.

## Layout
    app/            API and tests          scripts/     pipeline stages, tests, demos
    docker/         Dockerfile, base       security/    scanner rules, policy, exceptions, fixtures
    kubernetes/     manifests, hardening   falco/       rules, config, source-build notes
    docs/           documentation          reports/     evidence from the verification runs
    .github/        GitHub Actions CI       .gitlab-ci.yml  same chain for a GitLab runner

## Install (Ubuntu 24.04 x86_64, root)
Prerequisites: Docker Engine, about 15 GB free disk, 4 GB free RAM.

> `cluster.sh start-hardened` changes kernel settings (`kernel.panic`, `vm.overcommit_memory`) on the host, which
> under WSL2 means the whole WSL VM. It refuses to overwrite a K3s configuration it did not create.
> These steps have **not** been tried on WSL. If you use Docker Desktop, check that K3s starts before going further.

    sudo -i
    cd /path/to/devsecops-security-platform
    scripts/install-tools.sh                     # pinned, checksum-verified downloads
    # Falco: install the official package (falco.org/docs), or: falco/build/build-falco.sh /var/tmp/falco-build

## Run
    # 1. infrastructure
    scripts/registry.sh start
    scripts/cluster.sh start-baseline            # first time, on a fresh K3s state
    scripts/audit.sh before                      # baseline CIS audit
    scripts/cluster.sh start-hardened
    scripts/bootstrap-k8s.sh                     # namespace, policies, RBAC, Service, random app secret
    scripts/audit.sh after

    # 2. push-triggered pipeline (deployer token lasts 1 h; re-issue when it expires)
    mkdir -p /srv/lab
    scripts/deployer-kubeconfig.sh /srv/lab/deployer.kubeconfig
    scripts/setup-local-ci.sh /srv/lab/ci.git
    echo 'export DEPLOY_KUBECONFIG=/srv/lab/deployer.kubeconfig' > /srv/lab/ci.git/ci.env
    git push /srv/lab/ci.git HEAD:main

`git` needs a repository with at least one commit (the delivered one has its history).
Settings for `ci.env` when registries or the Trivy database are unreachable:

    export BASE_IMAGE=devsecops-base:noble       # build it first: docker/base/build-base.sh (needs mmdebstrap)
    export WHEELS_DIR=/srv/lab/wheels            # scripts/fetch-wheels.sh, then copy docker/wheels/*.whl there
    export ALLOW_DEGRADED=1                      # pip-audit instead of Trivy CVE scan; see docs/SECURITY_POLICY.md

With normal internet access set none of these. The strict gate may then **block** on fixable OS CVEs in the base
image: that is the policy working, so update the base image or record an exception.

## Test and demonstrate
    scripts/stage-test.sh                        # 16 application + 18 gate tests
    scripts/test-scanners.sh                     # each scanner catches its fixture
    scripts/demo-reject.sh /srv/lab/ci.git       # Demo 1: secret, vulnerable code, vulnerable dependency
    ALLOW_DEGRADED=1 scripts/demo-reject-image.sh   # gate 2 rejects a bad image (drop the variable if Trivy works)
    scripts/test-k8s.sh                          # app, RBAC, Pod Security, NetworkPolicy, admission
    scripts/audit-compare.py .run/cis-audit/before.json .run/cis-audit/after.json   # Demo 2 (after the two audits above)
    scripts/test-falco.sh                        # Demo 3 (FALCO_ENV=container-plugin for official packages)

New results go to `.run/` (ignored by git).

## Stop
    scripts/falco.sh stop; scripts/cluster.sh destroy; scripts/registry.sh stop

## GitHub Actions (verified 2026-12-10)
`.github/workflows/ci.yml` runs the same scripts: unit tests, source scan and gate 1, then build, image scan and
gate 2. It needs no runner setup and no secrets. Publishing and deploying are not in the workflow because they
need the local registry, the K3s cluster and the deployer kubeconfig. The scanners are pinned to the versions in
`scripts/install-tools.sh` and their release checksums are verified before use.

First real results (run 48572676277, commit `4c76b27`):

| Job | Result |
|---|---|
| Unit tests (application and gate) | PASS, 34 tests |
| Source security, gate 1 (Semgrep, Gitleaks, Trivy, pip-audit) | PASS |
| Image build and security, gate 2 | **BLOCKED**: 9 fixable HIGH CVEs in `python:3.12-slim` (glibc, OpenSSL, zstd) |

Gate 2 did its job: the base image is not clean, so nothing is published. Proof and fix options:
`reports/image-scanning/base-image-block-github.md`. Update the base image, or add a dated exception; do not
weaken the rule.

## GitLab (not yet verified)
Push to a GitLab project, register a shell runner tagged `devsecops-local` on this host, add the protected File
variable `DEPLOY_KUBECONFIG`, protect the default branch, and **do not run pipelines from forks**: a shell runner
with Docker access executes repository code on the host. A 1-hour deployer token is too short for a stored
variable; issue it with `TTL=24h` and rotate, or generate it on the runner.

## Acceptance status
| ID | Criterion | Status | Evidence and limits |
|---|---|---|---|
| A1 | Application works | PASS | `reports/pipeline/app-tests.xml`: 16/16 |
| A2 | Image builds | PASS | On the local Ubuntu base only |
| A3 | Semgrep | PASS | `reports/source-scanning/` |
| A4 | Gitleaks | PASS | Fictitious keys detected and blocked |
| A5 | Trivy filesystem scan | **PARTIAL** | Misconfiguration scan works (found a real issue). CVE scan **blocked** |
| A6 | Trivy image scan | **PARTIAL** | Secret and misconfiguration scan work. **No OS package CVEs checked** |
| A7 | Security gates | **PARTIAL** | Accept and reject shown with the local push pipeline, in degraded mode. GitLab not run |
| A8 | Registry | PASS | Local registry; pulled back by digest |
| A9 | Kubernetes deployment | PASS | K3s, not Kind |
| A10 | kube-bench | PASS | `reports/cis-audit/before.*` |
| A11 | Hardening | PASS | `kubernetes/` |
| A12 | Before/after audit | PASS | 64/3/51 to 77/1/40 (pass/fail/warn) |
| A13 | Falco operational | PASS | Patched source build, run on the host |
| A14 | Custom rules | PASS | 7/7 rules fired; no alert during normal traffic |
| A15 | End to end | **PARTIAL** | Commit to running pod works locally; CVE stage degraded, GitLab not run |
| A16 | Documentation | PASS | `docs/` |
| A17 | Limitations documented | PASS | `docs/PROJECT_REPORT.md`, `docs/KUBERNETES_HARDENING.md` |
| A18 | GitHub Actions workflow | **PASS for tests and gate 1** | Run 48572676277: 34 tests pass, gate 1 passes, gate 2 blocks 9 fixable HIGH CVEs in the base image (`reports/image-scanning/base-image-block-github.md`) |
