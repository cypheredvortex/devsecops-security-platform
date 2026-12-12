# Security console engineering report

## Architecture assessment

The repository shipped a Flask user-management API, a SQLite database, security pipeline scripts, K3s manifests,
and recorded verification evidence. It had no frontend or reporting API. The existing API serves
`GET /healthz`, `POST /users`, `POST /login`, and bearer-authenticated `GET /profile`. SQLite stores usernames
and password hashes. The console has no reason to query those records. CI and runtime processes already write
JUnit XML, JSON gate decisions, kube-bench JSON, Falco JSON Lines, and verification summaries. Those artifacts are
the reporting source of record.

The console runs in a separate, read-only Flask process on IPv4 loopback. It uses the project's Flask version,
the Python standard library, and browser-native HTML, CSS, and JavaScript. The existing API container, SQLite
schema, user authentication, CI scripts, release gates, and Kubernetes manifests retain their existing entry
points and behavior. The console makes one fixed-path HTTP request to the configured loopback workload for
health. Evidence retrieval is restricted to a fixed set of files. The API returns selected fields and excludes
raw scanner messages, secret values, Falco command lines, and kube-bench remediation commands.

## Pages and interactions

| Page | Components and controls |
| --- | --- |
| Overview | Health, gate, CIS, and Falco cards. Benchmark bars, release steps, recent events, and the recorded image digest. Cards link to their corresponding views. |
| Release pipeline | Source and image verdicts with degraded coverage labels, unit test totals, stage outcomes, negative controls, and searchable gate findings. |
| Cluster audit | Baseline and hardened count bars when both files use the same benchmark, searchable CIS controls, and recorded Kubernetes checks. |
| Runtime detection | Priority distribution linked to the alert table, UTC date bounds, priority selection, search, sorting, pagination, and detail dialogs. |

The design uses a dark slate palette with green navigation accents and status colors paired with text.
Shared CSS tokens govern spacing, type, panel borders, status badges, focus rings, and form controls.
The layout switches from an always-visible sidebar to a keyboard-accessible mobile menu. Data tables have
scroll regions, labelled columns and controls, sortable header buttons, and live record counts. Native dialogs
support keyboard dismissal and return focus to the row control. The evidence selection persists in the browser.

## Data contract and lineage

`GET /api/console/snapshot/local` reads `.run/` for the pipeline, gate and JUnit outputs and the one-command lab.
For workspaces with older rehearsal data, it reads `.run/demo-live/` for supplemental evidence when no lab audit or
Kubernetes check log exists at the top level.
`GET /api/console/snapshot/archive` reads only the corresponding checked-in files under `reports/`.
The two sources can capture different runs. A published digest and a failed pipeline summary can both be
present when publication was subsequently completed outside that recorded run. Each panel identifies its file.

| Section | Source and calculation |
| --- | --- |
| Workload health | `GET /api/console/health` calls the existing `GET /healthz`. Healthy requires HTTP 200 and the expected `{"status":"ok"}` object. The console displays the probe timestamp and upstream HTTP status when available. |
| Release stages | `pipeline/summary.txt`. Stage status, exit code, and commit are read from the recorded run. |
| Gate cards and findings | `source-scanning/gate-source.json` and `image-scanning/gate-image.json`. The overview counts passing gates among readable reports. Finding totals count each reported action. |
| Unit tests | `pipeline/app-tests.xml` and `pipeline/gate-tests.xml`. Passed equals total minus failures, errors, and skipped. |
| Rejection controls | Source and image demo summary logs. The console shows only verified outcomes logged by the existing rejection scripts. |
| CIS comparison and controls | `cis-audit/before.json` and `cis-audit/after.json`. The chart uses benchmark check totals verified against the individual results. Each bar starts at zero and shares one count scale. |
| Kubernetes verification | Local `kubernetes-tests.log` or archived `kubernetes/tests.log`. Records come from the saved check output. |
| Runtime alerts | `runtime-detection/alerts.jsonl`. Events have a rule, priority, and UTC timestamp. Priority counts represent the loaded window, capped at 1,000 valid events from the last 1 MiB. |
| Image reference | `pipeline/image.ref`. The recorded registry reference is shown with its immutable digest. |

Each report response carries a relative source path, filesystem modification time where available, and an
availability status. The console rereads the files and probes health on page load, dataset change, or Refresh.
Missing and unreadable reports have distinct messages. The Falco reader reports skipped non-event or malformed
lines. If a snapshot request fails, the console removes the previous snapshot and shows a retry state.

## Files

| Change | Files |
| --- | --- |
| Created | `app/src/console_app.py` |
| Created | `app/src/console/index.html`, `app/src/console/static/console.css`, `app/src/console/static/components.js`, `app/src/console/static/console.js` |
| Created | `app/tests/test_console.py`, `app/tests/browser_console.py`, `docs/CONSOLE.md` |
| Changed | `README.md` adds a launch section. |
| Removed | None. |

## Launch and validation

From the repository root on Windows or Linux with Python 3.12 or later:

```text
python main.py
```

Open [the console](http://127.0.0.1:8091/). For an already deployed K3s workload, the default probe uses
the local forward created by `kubectl -n devsecops port-forward --address 127.0.0.1 service/devsecops-app 8081:80`.
For the local Docker workload on port 8080, launch the console with `--workload-port 8080`.

Run the existing and new pytest suites from the repository root:

```text
python -m pytest -q -p no:cacheprovider app
python -m pytest -q -p no:cacheprovider security/tests
```

The optional browser check uses Playwright and installed Google Chrome against the running console. Install
Playwright in the test environment and run `python app/tests/browser_console.py` from the repository root.
It loads the actual reports over HTTP and writes its screenshots to `.run/console-screenshots/`.

### Verification results

- Pytest passed all 22 application and console cases and all 18 gate-policy cases. The console cases cover
  malformed and absent reports, archive isolation, summary consistency, sensitive-field omission, Falco limits,
  host restrictions, and real HTTP responses from the health probe.
- Chrome browser checks used the running console and actual report files. They covered navigation, dataset
  persistence, charts, search, filter clearing, sorting, pagination, date validation, modal focus and dismissal,
  failed snapshot recovery, and layouts at 320, 390, 768, 1024, and 1440 pixels.
- The K3s workload returned HTTP 200 through the Windows loopback forward. The cluster verification script
  passed all 20 checks, including API authentication, NetworkPolicy, Pod Security, digest admission, and RBAC.
- During validation I corrected a desktop menu visibility rule, accessible select labels, wrapped chart counts,
  and captured screenshots from the top of each page. The frontend uses native ES modules, so there is no build
  or TypeScript step. Python source is checked with Ruff and byte compilation.

## Operational limits

- Live status covers the configured Flask health endpoint at the time shown. Cluster and CI panels describe the
  available evidence files. The repository has no authenticated reporting service, cluster watch, or job database.
- Baseline comparison requires two kube-bench outputs from the selected dataset. The local workspace currently
  has a hardened report. The bundled archive has both benchmarks.
- Alert access is a bounded file snapshot with explicit refresh. The console offers no alert acknowledgement,
  user administration, or deployment controls. Those operations would require a separate authenticated
  operator workflow and appropriate authorization.
- The CLI is intended for a local operator or a demonstration. Publishing this console would require operator
  authentication, a deployment topology, and review of which evidence may leave the host.
