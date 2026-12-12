import {badge, bar, el, empty, foot, formatNumber, link, metric, missing, panel, source, table, time, tone} from "./components.js";

const pages = {
  overview: ["Security overview", "Review release gates, cluster hardening and runtime evidence from this workspace."],
  pipeline: ["Release pipeline", "Inspect recorded pipeline stages, test results and security gate findings."],
  audit: ["Cluster audit", "Explore kube-bench results and verification of the cluster’s workload controls."],
  runtime: ["Runtime detection", "Review recorded Falco alerts by priority, rule and UTC date."],
};
const auditLabels = {PASS: "Passed", FAIL: "Failed", WARN: "Warnings", INFO: "Informational"};
const stages = {test: "Unit tests", "source-scan": "Source scan", "source-gate": "Source gate",
  build: "Image build", "image-scan": "Image scan", "image-gate": "Image gate",
  publish: "Registry publish", deploy: "Kubernetes deploy"};
const priorities = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"];
const byId = id => document.getElementById(id);
const view = byId("view");
const dataset = byId("dataset");
const refresh = byId("refresh");
const detail = byId("details");
const menu = byId("menu");
let evidence = null;
let health = null;
let loading = false;
let generation = 0;
let filters = {};
let error = "";

function inspect(title, pairs) {
  byId("detail-title").textContent = title;
  const content = el("dl");
  for (const [name, value] of pairs) {
    const row = el("div", "detail-row");
    row.append(el("dt", "", name), el("dd", "", value));
    content.append(row);
  }
  byId("detail-body").replaceChildren(content);
  detail.showModal();
  byId("close-details").focus();
}

function headingAction(text, page) {
  return link(text + " ↗", page);
}

function withEvidence(title, description, record, build, action = null) {
  const {section, body} = panel(title, description, action);
  body.append(record?.data === null || !record ? empty(missing(record)) : build(record.data));
  foot(section, source(record));
  return section;
}

function stagePanel(compact = false) {
  const record = evidence.pipeline;
  const data = record.data;
  return withEvidence("Release stages", data?.commit ? "Recorded run · " + data.commit :
    "Stages recorded in the pipeline summary", record, run => {
    const block = el("div", "stack");
    const list = el("ol", "stage-list");
    for (const stage of run.stages) {
      const row = el("li");
      const label = stages[stage.name] || stage.name;
      row.append(el("span", "", label + (stage.exitCode === null ? "" : " · exit " + stage.exitCode)), badge(stage.status));
      list.append(row);
    }
    block.append(list);
    if (!compact) block.append(el("p", "muted", run.stoppedAt ?
      "This run stopped at " + (stages[run.stoppedAt] || run.stoppedAt).toLowerCase() + "." :
      run.outcome === "SUCCEEDED" ? "The recorded run completed." : "The summary has no final verdict."));
    return block;
  }, compact ? headingAction("Pipeline", "pipeline") : null);
}

function auditChart(compact = false) {
  const before = evidence.beforeAudit;
  const after = evidence.afterAudit;
  const baseline = before.data;
  const hardened = after.data;
  const matching = baseline && hardened && baseline.benchmark === hardened.benchmark;
  const runs = matching ? [["Baseline", baseline], ["Hardened", hardened]] :
    hardened ? [["Hardened", hardened]] : baseline ? [["Baseline", baseline]] : [];
  const {section, body} = panel("CIS benchmark", (runs.at(-1)?.[1].benchmark || "kube-bench") + " · check counts",
    compact ? headingAction("Audit", "audit") : null);
  if (!runs.length) {
    body.append(empty(before.status === "invalid" || after.status === "invalid" ?
      "The CIS reports could not be read." : "No CIS audit results are available."));
  } else {
    const chart = el("figure", "chart");
    const maxCount = Math.max(...runs.flatMap(([, run]) => Object.values(run.totals)), 1);
    const scale = Math.ceil(maxCount / 10) * 10;
    if (matching) {
      const legend = el("figcaption", "legend");
      legend.append(el("span", "", "Baseline"), el("span", "", "Hardened"));
      chart.append(legend);
    }
    for (const [status, label] of Object.entries(auditLabels)) {
      const row = el("div", "chart-row");
      const bars = el("div", "paired-bars");
      for (const [name, run] of runs) {
        bars.append(bar(name + " · " + label, run.totals[status], scale, tone(status), name === "Baseline" && Boolean(matching)));
      }
      row.append(el("span", "", label), bars,
        el("span", "num", runs.map(([, run]) => formatNumber(run.totals[status])).join(" / ")));
      chart.append(row);
    }
    body.append(chart);
    if (!matching) body.append(el("p", "chart-note", baseline && hardened ?
      "The audit versions differ. The chart shows the hardened report." :
      hardened ? "Baseline unavailable for this dataset." : "Hardened audit unavailable for this dataset."));
  }
  if (matching) foot(section, source(before));
  foot(section, source(hardened || !baseline ? after : before));
  return section;
}

function eventsPreview() {
  const record = evidence.alerts;
  return withEvidence("Recent recorded alerts", "Falco event time · UTC", record, data => {
    if (!data.events.length) return empty(data.ignoredLines ? "No valid Falco events in this file." : "No Falco alerts recorded.");
    const list = el("ol", "event-list");
    for (const event of data.events.slice(0, 4)) {
      const item = el("li");
      const label = el("div");
      const date = el("time", "", time(event.time, true));
      date.dateTime = event.time;
      label.append(el("strong", "", event.rule), date);
      item.append(label, badge(event.priority));
      list.append(item);
    }
    return list;
  }, headingAction("Alert explorer", "runtime"));
}

function workload() {
  const {section, body} = panel("Workload and deployment", "Live API probe and recorded image reference");
  const state = health ? {healthy: "Healthy", unreachable: "Unreachable", unexpected: "Unexpected"}[health.state] : "Unavailable";
  const row = el("div", "detail-row");
  row.append(el("span", "", health?.endpoint || "Health probe"), badge(state));
  body.append(row);
  if (health) body.append(el("p", "muted", "Checked " + time(health.checkedAt) +
    (health.httpStatus === null ? " · No HTTP response" : " · HTTP " + health.httpStatus)));
  const image = evidence.imageRef;
  const imageRow = el("div", "digest");
  imageRow.append(el("span", "muted", "Recorded registry digest"), el("code", "", image.data ?? missing(image)));
  body.append(imageRow);
  foot(section, source(image));
  return section;
}

function overview() {
  const grid = el("div", "metric-grid");
  const state = health ? {healthy: "Healthy", unreachable: "Unreachable", unexpected: "Unexpected"}[health.state] : "Unavailable";
  const gates = [evidence.sourceGate.data, evidence.imageGate.data];
  const counts = gates.filter(gate => gate?.verdict === "PASS").length;
  const available = gates.filter(Boolean).length;
  const audit = evidence.afterAudit.data;
  const alerts = evidence.alerts.data;
  grid.append(
    metric("Workload health", state, health ? "Checked " + time(health.checkedAt) : "Health probe unavailable", {color: tone(state), icon: "◉"}),
    metric("Release gates", available ? counts + " / " + available : "Unavailable",
      available ? "Passed · " + (available < 2 ? "1 report missing" : gates.some(gate => gate.degraded) ? "degraded coverage" : "full scan coverage") :
        "No readable gate results", {page: "pipeline"}),
    metric("Hardened CIS checks", audit ? formatNumber(audit.totals.PASS) + " passed" : "Unavailable",
      audit ? formatNumber(audit.totals.FAIL) + " failed · " + formatNumber(audit.totals.WARN) + " warnings" :
        missing(evidence.afterAudit), {page: "audit"}),
    metric("Falco alerts", alerts ? formatNumber(alerts.events.length) : "Unavailable",
      alerts?.limited ? "Recent records in bounded window" : alerts ? "Recorded events in selected file" : missing(evidence.alerts), {page: "runtime"}),
  );
  const row = el("div", "split");
  row.append(auditChart(true), stagePanel(true));
  const lower = el("div", "split");
  lower.append(eventsPreview(), workload());
  const content = el("div", "stack");
  content.append(grid, row, lower);
  return content;
}

function gatePanel(title, record) {
  return withEvidence(title, "Recorded gate decision", record, gate => {
    const area = el("div", "stack");
    const row = el("div", "detail-row");
    row.append(el("span", "", "Verdict"), badge(gate.verdict));
    area.append(row);
    area.append(el("p", "muted", gate.degraded ?
      "Degraded dependency scanning · Python fallback coverage." :
      gate.verdict === "ERROR" ? "The gate evaluated with errors." : "No degraded mode recorded."));
    area.append(el("p", "mono", Object.entries(gate.counts).map(([key, value]) => key + " " + formatNumber(value)).join("  ·  ")));
    if (gate.errorCount) area.append(el("p", "fail", formatNumber(gate.errorCount) + " gate errors"));
    return area;
  });
}

function testPanel() {
  const {section, body} = panel("Unit tests", "JUnit results recorded by the pipeline");
  for (const [name, record] of [["Application", evidence.appTests], ["Gate policy", evidence.gateTests]]) {
    const row = el("div", "detail-row");
    const test = record.data;
    row.append(el("span", "", name), el("strong", "", test ? `${test.passed} / ${test.tests} passed` : missing(record)));
    body.append(row);
    foot(section, source(record));
  }
  return section;
}

function rejectionPanel() {
  const sourceRecord = evidence.sourceControls;
  const imageRecord = evidence.imageControl;
  const {section, body} = panel("Rejection controls", "Recorded negative tests for source and image gates");
  const scenarios = {secret: "Fictitious secret", sast: "Source code control", dependency: "Dependency control"};
  const rows = (sourceRecord.data || []).map(item => [scenarios[item.scenario] + " · " + item.scanner, "BLOCKED"]);
  if (imageRecord.data) rows.push(["Test image · publish refused", "BLOCKED"]);
  if (!sourceRecord.data) rows.push(["Source controls", missing(sourceRecord)]);
  if (!imageRecord.data) rows.push(["Image control", missing(imageRecord)]);
  for (const [label, status] of rows) {
    const row = el("div", "detail-row");
    row.append(el("span", "", label), status === "BLOCKED" ? badge(status) : el("span", "muted", status));
    body.append(row);
  }
  foot(section, source(sourceRecord));
  foot(section, source(imageRecord));
  return section;
}

function pipeline() {
  const content = el("div", "stack");
  const gates = el("div", "split");
  gates.append(gatePanel("Source gate", evidence.sourceGate), gatePanel("Image gate", evidence.imageGate));
  const run = el("div", "split");
  run.append(stagePanel(), testPanel());
  content.append(gates, run, rejectionPanel());
  const results = [["Source", evidence.sourceGate], ["Image", evidence.imageGate]];
  if (results.some(([, record]) => record.data)) {
    const rows = results.flatMap(([stage, record]) =>
      (record.data?.findings || []).map(row => ({...row, stage, source: record.source})));
    content.append(table({
      title: "Gate findings", description: "Scanner rules, severities and recorded actions.", rows,
      columns: [{key: "stage", label: "Gate"}, {key: "tool", label: "Scanner"}, {key: "rule", label: "Rule"},
        {key: "severity", label: "Severity", order: ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL", "SECRET"]},
        {key: "action", label: "Action", format: badge}],
      filter: {key: "action", label: "Action", options: ["BLOCK", "WARN", "EXCEPTED"]},
      state: filters.findings ??= {},
      inspect: row => inspect(row.rule, [["Gate", row.stage], ["Scanner", row.tool], ["Severity", row.severity],
        ["Action", row.action], ["Report", row.source]]),
    }).section);
  }
  return content;
}

function audit() {
  const content = el("div", "stack");
  content.append(auditChart());
  const after = evidence.afterAudit;
  const before = evidence.beforeAudit;
  const report = after.data ? after : before;
  if (report.data) {
    const audits = table({
      title: "CIS controls", description: (after.data ? "Hardened" : "Baseline") + " kube-bench results.", rows: report.data.checks,
      columns: [{key: "id", label: "Control"}, {key: "check", label: "Check"}, {key: "status", label: "Result", format: badge}],
      filter: {key: "status", label: "Result", options: Object.keys(auditLabels)},
      state: filters.audit ??= {},
      inspect: row => inspect("CIS " + row.id, [["Check", row.check], ["Section", row.section], ["Result", row.status],
        ["Scored", row.scored ? "Yes" : "No"], ["Report", report.source]]),
    });
    foot(audits.section, source(report));
    content.append(audits.section);
  }
  const checks = evidence.clusterChecks;
  if (checks.data) {
    const rows = checks.data.checks;
    const tableView = table({
      title: "Kubernetes verification", description: "Recorded deployment, admission, network and RBAC checks.", rows,
      columns: [{key: "check", label: "Check"}, {key: "status", label: "Result", format: badge}],
      filter: {key: "status", label: "Result", options: ["PASS", "FAIL"]},
      state: filters.cluster ??= {},
    });
    foot(tableView.section, source(checks));
    content.append(tableView.section);
  } else content.append(withEvidence("Kubernetes verification", "", checks, () => null));
  return content;
}

function runtime() {
  const content = el("div", "stack");
  const record = evidence.alerts;
  if (!record.data) {
    content.append(withEvidence("Falco event log", "", record, () => null));
    return content;
  }
  const {events, limited, ignoredLines, limit} = record.data;
  const state = filters.events ??= {sort: "time", direction: -1};
  const eventTable = table({
    title: "Falco alerts", description: "Event times are shown in UTC.", rows: events, dates: true,
    columns: [{key: "rule", label: "Rule"}, {key: "priority", label: "Priority", format: badge, order: [...priorities].reverse()},
      {key: "time", label: "Event time (UTC)", format: value => el("span", "mono", time(value, true))}],
    filter: {key: "priority", label: "Priority", options: priorities, all: "All priorities"}, state,
    inspect: row => inspect(row.rule, [["Priority", row.priority], ["Event time", time(row.time, true)], ["Report", record.source]]),
  });
  const distribution = panel("Alert distribution", "Event count by priority. Select a priority to filter the table.");
  const chart = el("figure", "chart");
  const breakdown = priorities.map(priority => [priority, events.filter(event => event.priority === priority).length])
    .filter(([, count]) => count > 0);
  const buttons = [];
  const scale = Math.max(1, ...breakdown.map(([, count]) => count));
  for (const [priority, count] of breakdown) {
    const row = el("div", "chart-row");
    const button = el("button", "", priority);
    button.type = "button";
    button.addEventListener("click", () => eventTable.setFilter(state.filter === priority ? "" : priority));
    buttons.push([priority, button]);
    row.append(button, bar(priority, count, scale, tone(priority)), el("span", "num", formatNumber(count)));
    chart.append(row);
  }
  function syncChart() {
    for (const [priority, button] of buttons) button.setAttribute("aria-pressed", String(priority === state.filter));
  }
  eventTable.section.addEventListener("filterchange", syncChart);
  syncChart();
  distribution.body.append(breakdown.length ? chart : empty("No valid alerts are recorded in this window."));
  if (limited || ignoredLines) distribution.body.append(el("p", "chart-note",
    [limited ? `Recent window: up to ${formatNumber(limit)} valid events from the last 1 MiB.` : "",
      ignoredLines ? `${formatNumber(ignoredLines)} non-event or malformed lines skipped.` : ""].filter(Boolean).join(" ")));
  foot(eventTable.section, source(record));
  content.append(distribution.section, eventTable.section);
  return content;
}

const views = {overview, pipeline, audit, runtime};

function render() {
  const hash = location.hash.slice(1);
  const page = Object.hasOwn(pages, hash) ? hash : "overview";
  const [title, description] = pages[page];
  document.title = title + " · DevSecOps";
  byId("breadcrumb").textContent = page === "overview" ? "Overview" : title;
  document.querySelectorAll("[data-page]").forEach(nav => {
    if (nav.dataset.page === page) nav.setAttribute("aria-current", "page");
    else nav.removeAttribute("aria-current");
  });
  byId("page-heading").replaceChildren(el("p", "eyebrow", "Security operations"), el("h1", "", title), el("p", "", description));
  const caption = el("span", "", "Evidence · ");
  caption.append(el("strong", "", dataset.selectedOptions[0].textContent));
  byId("summary").replaceChildren(caption, el("span", "", evidence ? "Reports read " + time(evidence.readAt) : "Reports and live health probe"));
  const message = byId("message");
  message.hidden = !error;
  message.textContent = error;
  view.setAttribute("aria-busy", String(loading));
  if (loading) view.replaceChildren(empty("Reading workspace evidence…"));
  else if (evidence) view.replaceChildren(views[page]());
  else view.replaceChildren(empty("No evidence can be displayed. Use Refresh to try again."));
}

async function request(path) {
  const response = await fetch(path, {headers: {Accept: "application/json"}, signal: AbortSignal.timeout(8000)});
  if (!response.ok) throw new Error("HTTP " + response.status);
  return response.json();
}

const recordKeys = ["pipeline", "appTests", "gateTests", "sourceGate", "imageGate", "beforeAudit",
  "afterAudit", "alerts", "clusterChecks", "imageRef", "sourceControls", "imageControl"];
function validEvidence(value, selected) {
  return value?.dataset === selected && Number.isFinite(Date.parse(value.readAt)) &&
    recordKeys.every(key => typeof value[key]?.source === "string" && ["available", "invalid", "missing"].includes(value[key].status) &&
      (value[key].status === "available" ? (value[key].data !== null && value[key].data !== undefined) : value[key].data === null));
}

async function load() {
  const serial = ++generation;
  const selected = dataset.value;
  loading = true;
  error = "";
  evidence = null;
  health = null;
  refresh.disabled = true;
  render();
  const [reports, probe] = await Promise.allSettled([
    request("/api/console/snapshot/" + selected), request("/api/console/health"),
  ]);
  if (serial !== generation) return;
  if (reports.status === "fulfilled" && validEvidence(reports.value, selected)) evidence = reports.value;
  else error = "The console could not load this dataset.";
  if (probe.status === "fulfilled" && ["healthy", "unreachable", "unexpected"].includes(probe.value?.state)) health = probe.value;
  else error = [error, "The workload health probe is unavailable."].filter(Boolean).join(" ");
  loading = false;
  refresh.disabled = false;
  byId("announcement").textContent = error || "Evidence refreshed.";
  render();
}

function setMenu(open) {
  menu.setAttribute("aria-expanded", String(open));
  byId("sidebar").classList.toggle("open", open);
}

menu.addEventListener("click", () => setMenu(menu.getAttribute("aria-expanded") !== "true"));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
    setMenu(false);
    menu.focus();
  }
});
document.querySelector("#sidebar nav").addEventListener("click", event => {
  if (event.target.closest("a") && menu.getAttribute("aria-expanded") === "true") {
    setMenu(false);
    byId("content").focus();
  }
});
window.addEventListener("hashchange", () => {
  if (location.hash === "#content") return;
  render();
  byId("content").focus();
  window.scrollTo(0, 0);
});
byId("close-details").addEventListener("click", () => detail.close());
refresh.addEventListener("click", load);
dataset.addEventListener("change", () => {
  filters = {};
  try { localStorage.setItem("devsecops.evidence", dataset.value); } catch { /* Storage can be disabled. */ }
  load();
});
try {
  if (localStorage.getItem("devsecops.evidence") === "local") dataset.value = "local";
} catch { /* Storage can be disabled. */ }
load();
