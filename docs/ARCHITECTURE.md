# Architecture

One Linux host runs everything. No extra virtual machines.

```mermaid
flowchart TB
  dev[Developer] -->|git push| scm[(Git: bare repo or GitLab)]
  scm --> ci[Pipeline runner]
  subgraph host[Linux host]
    ci --> src[Semgrep, Gitleaks, Trivy fs] --> g1{Gate 1}
    g1 -->|PASS| build[docker build] --> img[Trivy image] --> g2{Gate 2}
    g2 -->|PASS| reg[(Registry 127.0.0.1:5000)]
    reg -->|digest| dep[Deploy as deployer SA]
    subgraph k8s[K3s]
      adm[Admission: digest allow-list + Pod Security] --> pod[App pod]
      np[NetworkPolicy] -.- pod
    end
    dep --> adm
    reg -->|pull by digest| pod
    bench[kube-bench] -.audits.-> k8s
    falco[Falco eBPF] -.observes syscalls.-> pod
    falco --> alerts[(alerts.jsonl)]
  end
  g1 -->|BLOCKED or ERROR| stop[Stop: nothing built]
  g2 -->|BLOCKED or ERROR| stop2[Stop: nothing published]
```

## Pipeline sequence
```mermaid
sequenceDiagram
  participant D as Developer
  participant P as Pipeline
  participant S as Scanners
  participant G as gate.py
  participant R as Registry
  participant K as K3s API
  D->>P: git push
  P->>P: unit tests
  P->>S: scan source
  S-->>G: reports + exit codes
  G-->>P: PASS / BLOCKED / ERROR
  P->>P: build image (only after PASS)
  P->>S: scan image
  S-->>G: reports
  G-->>P: PASS / BLOCKED / ERROR
  P->>R: push the scanned image ID
  R-->>P: digest
  P->>K: apply manifests with image@digest
  K->>R: pull by digest
  K-->>P: rollout status, running digest checked
```

## Responsibilities
| Component | Responsibility | Talks to |
|---|---|---|
| `scripts/pipeline.sh` / `.gitlab-ci.yml` | Stage order; stop at first failure | all stages |
| `scripts/gate.py` | The only release decision | scanner reports, `security/policies/` |
| Registry | Stores approved images; loopback only | Docker, K3s containerd |
| `bootstrap-k8s.sh` (admin) | Namespace, RBAC, NetworkPolicy, Service, Secret, admission policy | K8s API |
| `stage-deploy.sh` (deployer) | Deployment and ConfigMap only | K8s API with a short-lived token |
| App pod | REST API on 8080, SQLite on an emptyDir | clients labelled `access=app-client` |
| Falco | Host process reading syscalls through eBPF | writes `alerts.jsonl` |

## Container lifecycle
Commit → tag `devsecops-app:<commit>` → image ID recorded → scanned by that ID → publish refuses if the tag moved →
registry digest recorded → deployed as `@sha256:` → running `imageID` compared with the digest.

## Runtime monitoring flow
Syscall → eBPF probe → Falco rule engine → JSON alert. Without the container plugin, a pod is recognised by its
cgroup path, which contains the pod UID; `test-falco.sh` uses that UID to confirm alerts belong to the app pod.
