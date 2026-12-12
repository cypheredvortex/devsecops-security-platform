# DevSecOps Security Platform

A small Flask API protected end to end: source and secret scanning, a release gate, image scanning, a digest-pinned
registry, a hardened single-node Kubernetes cluster and Falco runtime detection.

## Quick start

From the repository root, with Python 3.12 or later:

```text
python main.py
```

Open [the security console](http://127.0.0.1:8091/). The first launch installs hash-verified dependencies
in `.venv/console`. The dashboard opens the bundled pipeline, CIS and Falco evidence by default.
Choose **Local workspace** for newly generated reports. The workload health probe uses `127.0.0.1:8081/healthz`
by default. Use `--workload-port 8080` for an API already listening on port 8080.

The live lab requires Docker Engine, K3s, kube-bench, the scanners and Falco on a dedicated Ubuntu host.
After [installing the prerequisites](#install-ubuntu-2404-x86_64-root), run `sudo python3 main.py --lab` from
a checkout on the host. It records the baseline and hardened audits, runs the strict local pipeline and starts Falco
after a successful deployment. For a push-triggered CI demo, follow [the manual lab steps](#run).
Set `FALCO_ENV=container-plugin` when launching the lab with the official Falco package and its container plugin.

Pour la remise, lire le [guide de livraison](docs/LIVRAISON.md) et le [bilan de vérification](#acceptance-status).

## Original lab environment
The bundled cluster and release reports come from a cloud Linux VM (Ubuntu 24.04, kernel 6.18, 2 CPU, 8 GB).
The VM could not reach public container registries, GitLab.com or `download.falco.org`.

| Requested | Used | Reason |
|---|---|---|
| Kind | K3s v1.34.9 | Kind's node image needs a registry; K3s ships an offline image bundle |
| GitLab CI + Runner | `.gitlab-ci.yml` (**never executed**) and a local `git push` hook running the same scripts | No GitLab access |
| Official Python image | Ubuntu 24.04 base built from the Ubuntu archive | No Docker Hub on that VM. The default runtime now uses `python:3.12-alpine` with distribution updates |
| Trivy CVE scanning | `pip-audit` fallback, labelled DEGRADED in the archived local run | Trivy's database could not be downloaded on that VM |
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
Prerequisites: Docker Engine, internet access, about 15 GB free disk, 4 GB free RAM and Falco-compatible kernel support.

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
Optional settings for `ci.env` when Docker Hub is unreachable:

    export BASE_IMAGE=devsecops-base:noble       # build it first: docker/base/build-base.sh (needs mmdebstrap)
    export WHEELS_DIR=/srv/lab/wheels            # scripts/fetch-wheels.sh, then copy docker/wheels/*.whl there

On WSL with Docker Desktop and a registry running inside the Ubuntu distro, install `skopeo` and set
`REGISTRY_TRANSPORT=skopeo` so the publish stage can reach the WSL loopback registry. This transport requires an OCI
export from Docker and verifies that the registry receives the scanned manifest digest.
Docker Desktop and K3s can use different forwarding backends on WSL. The
[delivery report](reports/verification-livraison.md) describes the forwarding issue observed during the Kubernetes tests.

The base image still needs access to its distribution's package repositories. `ALLOW_DEGRADED=1` allows diagnostic
scans during a Trivy outage. The publish stage requires both gates to pass with full coverage. Gate 2 blocks known image
CVEs at every severity, including findings without a fix. See the [security policy](docs/SECURITY_POLICY.md).

## Test and demonstrate
    scripts/stage-test.sh                        # application, console and gate tests
    scripts/test-scanners.sh                     # each scanner catches its fixture
    scripts/demo-reject.sh /srv/lab/ci.git       # Demo 1: secret, vulnerable code, vulnerable dependency
    ALLOW_DEGRADED=1 scripts/demo-reject-image.sh   # gate 2 rejects a bad image (drop the variable if Trivy works)
    scripts/test-k8s.sh                          # app, RBAC, Pod Security, NetworkPolicy, admission
    scripts/audit-compare.py .run/cis-audit/before.json .run/cis-audit/after.json   # Demo 2 (after the two audits above)
    scripts/test-falco.sh                        # Demo 3 (FALCO_ENV=container-plugin for official packages)

New results go to `.run/` (ignored by git).

## Stop
    scripts/falco.sh stop; scripts/cluster.sh destroy; scripts/registry.sh stop

## GitHub Actions
`.github/workflows/ci.yml` runs the same scripts: unit tests, source scan and gate 1, then build, image scan and
gate 2. It needs no runner setup and no secrets. Publishing and deploying are not in the workflow because they
need the local registry, the K3s cluster and the deployer kubeconfig. The scanners are pinned to the versions in
`scripts/install-tools.sh` and their release checksums are verified before use.

On December 12, 2026, [run 48977514673](https://github.com/cypheredvortex/devsecops-security-platform/actions/runs/48977514673)
passed the tests and both security gates for commit `da4eda1`. A local push of that commit also passed all eight
stages through deployment by digest. See the [delivery audit](docs/LIVRAISON.md#vérification-de-livraison).

Earlier results (run 48572676277, commit `4c76b27`):

| Job | Result |
|---|---|
| Unit tests (application and gate) | PASS, 34 tests |
| Source security, gate 1 (Semgrep, Gitleaks, Trivy, pip-audit) | PASS |
| Image build and security, gate 2 | **BLOCKED**: 9 fixable HIGH CVEs in `python:3.12-slim` (glibc, OpenSSL, zstd) |

Gate 2 stopped the release. The [GitHub run report](reports/image-scanning/base-image-block-github.md) records the
findings under the policy used on December 10. The Docker build now applies distribution updates, and the updated
image policy blocks every reported CVE.

## GitLab (not yet verified)
Push to a GitLab project, register a shell runner tagged `devsecops-local` on this host, add the protected File
variable `DEPLOY_KUBECONFIG`, protect the default branch, and **do not run pipelines from forks**: a shell runner
with Docker access executes repository code on the host. A 1-hour deployer token is too short for a stored
variable; issue it with `TTL=24h` and rotate, or generate it on the runner.

## Acceptance status
| ID | Criterion | Status | Evidence and limits |
|---|---|---|---|
| A1 | Application and console tests | PASS | 48 application, console and gate tests on the delivery revision |
| A2 | Image builds | PASS | Updated `python:3.12-alpine` image built locally and on GitHub |
| A3 | Semgrep | PASS | `reports/source-scanning/` |
| A4 | Gitleaks | PASS | Fictitious keys detected and blocked |
| A5 | Trivy filesystem scan | PASS | Trivy detected 11 findings in the dependency control and six in the Dockerfile control |
| A6 | Trivy image scan | PASS | Historical Debian image blocked. Delivery image passed with OS and Python package coverage |
| A7 | Security gates | PASS for blocking | Source rejection logs and GitHub Gate 2 provide evidence. Publishing now requires strict gate results |
| A8 | Registry | PASS | Local registry; pulled back by digest |
| A9 | Kubernetes deployment | PASS | K3s, not Kind |
| A10 | kube-bench | PASS | `reports/cis-audit/before.*` |
| A11 | Hardening | PASS | `kubernetes/` |
| A12 | Before/after audit | PASS | 64/3/51 to 77/1/40 (pass/fail/warn) |
| A13 | Falco operational | PASS | Original source build and official package verified on their respective lab hosts |
| A14 | Custom rules | PASS | 7/7 rules fired; no alert during normal traffic |
| A15 | End to end | PASS | Local push of `da4eda1` passed both strict gates, published the approved digest and rolled out K3s |
| A16 | Documentation | PASS | `docs/` |
| A17 | Limitations documented | PASS | `docs/PROJECT_REPORT.md`, `docs/KUBERNETES_HARDENING.md` |
| A18 | GitHub Actions workflow | PASS | Run 48977514673 passed all three jobs |
