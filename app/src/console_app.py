"""Read-only loopback console for the DevSecOps project reports."""

import argparse
import json
import re
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException
from os import fstat
from pathlib import Path
from xml.etree import ElementTree

from flask import Flask, abort, jsonify, render_template

ROOT = Path(__file__).resolve().parents[2]
DATASETS = {
    "local": ".run",
    "archive": "reports",
}
MAX_REPORT_BYTES = 8 * 1024 * 1024
ALERT_WINDOW_BYTES = 1024 * 1024
ALERT_LIMIT = 1000
AUDIT_STATUSES = ("PASS", "FAIL", "WARN", "INFO")
FINDING_ACTIONS = ("BLOCK", "WARN", "EXCEPTED")
FALCO_PRIORITIES = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug")


def require(condition):
    if not condition:
        raise ValueError("Unexpected report schema")


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def report(root, source, parse, *, tail=False):
    path = (root / source).resolve()
    evidence = {"source": source, "modified": None, "status": "missing", "data": None}
    try:
        require(path.is_relative_to(root))
        with path.open("rb") as content:
            stat = fstat(content.fileno())
            evidence["modified"] = timestamp(stat.st_mtime)
            limit = ALERT_WINDOW_BYTES if tail else MAX_REPORT_BYTES
            truncated = stat.st_size > limit
            if tail and truncated:
                content.seek(stat.st_size - limit)
            require(tail or not truncated)
            raw = content.read(min(stat.st_size, limit))
            if tail and truncated:
                raw = raw.partition(b"\n")[2]
        evidence["data"] = parse(raw, truncated) if tail else parse(raw.decode("utf-8-sig"))
        evidence["status"] = "available"
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, ElementTree.ParseError):
        evidence["status"] = "invalid"
    return evidence


def parse_pipeline(raw):
    stages = []
    commit = outcome = stopped_at = None
    for line in raw.splitlines():
        stage = re.fullmatch(r"(PASS|FAIL)\s+([a-z-]+)(?: \(exit (\d+)\))?", line)
        if stage:
            status, name, code = stage.groups()
            stages.append({"name": name, "status": status, "exitCode": int(code) if code else None})
        run = re.fullmatch(r"commit ([a-f0-9]{7,64}|uncommitted): PIPELINE (SUCCEEDED|FAILED)(?: at ([a-z-]+); later stages not executed)?", line)
        if run:
            commit, outcome, stopped_at = run.groups()
    require(stages)
    return {"stages": stages, "commit": commit, "outcome": outcome, "stoppedAt": stopped_at}


def parse_gate(raw):
    obj = json.loads(raw)
    require(obj["stage"] in ("source", "image") and obj["verdict"] in ("PASS", "BLOCKED", "ERROR"))
    require(type(obj["degraded"]) is bool and isinstance(obj["findings"], list) and isinstance(obj["errors"], list))
    findings = []
    for row in obj["findings"]:
        require(row["action"] in FINDING_ACTIONS)
        fields = ("tool", "rule", "severity", "action")
        require(all(isinstance(row[key], str) for key in fields))
        findings.append({key: row[key][:160] for key in fields})
    counts = {action: sum(row["action"] == action for row in findings) for action in FINDING_ACTIONS}
    return {"verdict": obj["verdict"], "degraded": obj["degraded"], "counts": counts,
            "errorCount": len(obj["errors"]), "findings": findings}


def parse_tests(raw):
    xml = ElementTree.fromstring(raw)
    suites = [xml] if xml.tag == "testsuite" else xml.findall("testsuite")
    require(suites)
    totals = {key: sum(int(suite.attrib[key]) for suite in suites) for key in ("tests", "failures", "errors", "skipped")}
    totals["passed"] = totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"]
    require(all(value >= 0 for value in totals.values()))
    return totals


def parse_audit(raw):
    obj = json.loads(raw)
    totals = {status: obj["Totals"][f"total_{status.lower()}"] for status in AUDIT_STATUSES}
    require(all(type(value) is int and value >= 0 for value in totals.values()))
    rows = []
    controls = obj["Controls"]
    require(isinstance(controls, list) and controls)
    benchmarks = {control["version"] for control in controls}
    require(len(benchmarks) == 1)
    for control in controls:
        for group in control["tests"]:
            for row in group["results"]:
                require(row["status"] in AUDIT_STATUSES and type(row["scored"]) is bool)
                rows.append({
                    "id": row["test_number"], "check": row["test_desc"], "section": group["desc"],
                    "status": row["status"], "scored": row["scored"],
                })
    require(all(sum(row["status"] == key for row in rows) == value for key, value in totals.items()))
    return {"benchmark": benchmarks.pop(), "totals": totals, "checks": rows}


def parse_alerts(raw, truncated):
    rows = []
    ignored = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            rule, priority, time = obj["rule"], obj["priority"], obj["time"]
            require(isinstance(rule, str) and 0 < len(rule) <= 160 and priority in FALCO_PRIORITIES)
            moment = datetime.fromisoformat(time)
            require(moment.tzinfo is not None)
            rows.append({"rule": rule, "priority": priority, "time": moment.astimezone(UTC).isoformat()})
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            ignored += 1
    rows.sort(key=lambda row: row["time"], reverse=True)
    return {"events": rows[:ALERT_LIMIT], "ignoredLines": ignored, "limited": truncated or len(rows) > ALERT_LIMIT,
            "limit": ALERT_LIMIT}


def parse_checks(raw):
    checks = []
    for line in raw.splitlines():
        match = re.fullmatch(r"\[\d{2}:\d{2}:\d{2}\] (PASS|FAIL) ([^\r\n]+)", line)
        if match:
            status, name = match.groups()
            checks.append({"check": name.partition(" [")[0][:220], "status": status})
    require(checks)
    return {"checks": checks}


def parse_digest(raw):
    image = raw.strip()
    require(re.fullmatch(r"localhost:5000/devsecops-app@sha256:[a-f0-9]{64}", image))
    return image


def parse_source_controls(raw):
    checks = []
    for scenario, scanner in re.findall(
        r"^\[\d{2}:\d{2}:\d{2}\] PASS (secret|sast|dependency): blocked by ([a-z-]+); deployment unchanged",
        raw,
        re.MULTILINE,
    ):
        checks.append({"scenario": scenario, "scanner": scanner})
    require(checks)
    return checks


def parse_image_control(raw):
    require(re.search(r"^\[\d{2}:\d{2}:\d{2}\] PASS image rejected by gate 2 and not published\s*$", raw, re.MULTILINE))
    return True


def snapshot(root, dataset):
    base = DATASETS[dataset]
    supplemental = base
    if dataset == "local" and not (root / base / "kubernetes-tests.log").is_file():
        supplemental = base if (root / base / "cis-audit/after.json").is_file() else f"{base}/demo-live"
    local = dataset == "local"
    return {
        "dataset": dataset,
        "readAt": datetime.now(UTC).isoformat(),
        "pipeline": report(root, f"{base}/pipeline/summary.txt", parse_pipeline),
        "appTests": report(root, f"{base}/pipeline/app-tests.xml", parse_tests),
        "gateTests": report(root, f"{base}/pipeline/gate-tests.xml", parse_tests),
        "sourceGate": report(root, f"{base}/source-scanning/gate-source.json", parse_gate),
        "imageGate": report(root, f"{base}/image-scanning/gate-image.json", parse_gate),
        "beforeAudit": report(root, f"{supplemental}/cis-audit/before.json", parse_audit),
        "afterAudit": report(root, f"{supplemental}/cis-audit/after.json", parse_audit),
        "alerts": report(root, f"{supplemental}/runtime-detection/alerts.jsonl", parse_alerts, tail=True),
        "clusterChecks": report(root, f"{supplemental}/{'kubernetes-tests.log' if local else 'kubernetes/tests.log'}", parse_checks),
        "imageRef": report(root, f"{supplemental}/pipeline/image.ref", parse_digest),
        "sourceControls": report(root, f"{supplemental}/{'source-rejection.log' if local else 'source-scanning/rejected-commits/tests.log'}", parse_source_controls),
        "imageControl": report(root, f"{supplemental}/{'image-rejection.log' if local else 'image-scanning/rejected-image/gate.log'}", parse_image_control),
    }


def workload_health(port):
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    status = None
    state = "unreachable"
    try:
        connection.request("GET", "/healthz", headers={"Accept": "application/json"})
        response = connection.getresponse()
        status = response.status
        state = "unexpected"
        if status == 200 and json.loads(response.read(4096)) == {"status": "ok"}:
            state = "healthy"
    except (OSError, HTTPException, ValueError, RecursionError):
        pass
    finally:
        connection.close()
    return {"state": state, "httpStatus": status, "endpoint": f"http://127.0.0.1:{port}/healthz",
            "checkedAt": datetime.now(UTC).isoformat()}


def create_console(root=ROOT, workload_port=8081):
    root = Path(root).resolve()
    app = Flask(__name__, static_folder="console/static", template_folder="console")
    app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1", "[::1]"]

    @app.after_request
    def secure_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/console/snapshot/<dataset>")
    def evidence(dataset):
        if dataset not in DATASETS:
            abort(404)
        return jsonify(snapshot(root, dataset))

    @app.get("/api/console/health")
    def health():
        return jsonify(workload_health(workload_port))

    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8091, help="Console port on 127.0.0.1")
    parser.add_argument("--workload-port", type=int, default=8081, help="Existing API port on 127.0.0.1")
    args = parser.parse_args()
    if not all(1 <= port <= 65535 for port in (args.port, args.workload_port)) or args.port == args.workload_port:
        parser.error("Choose distinct TCP ports between 1 and 65535.")
    create_console(workload_port=args.workload_port).run(host="127.0.0.1", port=args.port, use_reloader=False)


if __name__ == "__main__":
    main()
