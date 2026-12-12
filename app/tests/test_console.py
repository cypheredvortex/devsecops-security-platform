import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from console_app import ALERT_LIMIT, create_console, parse_alerts


def test_console_routes_keep_scope_local(tmp_path):
    client = create_console(tmp_path).test_client()
    page = client.get("/")
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert page.headers["Cache-Control"] == "no-store"
    assert client.get("/static/console.js").status_code == 200
    assert client.get("/api/console/snapshot/unknown").status_code == 404
    assert client.get("/api/console/snapshot/archive", headers={"Host": "external.example"}).status_code == 400
    assert client.post("/api/console/snapshot/archive").status_code == 405


def test_workspace_does_not_fall_back_to_archive(tmp_path):
    report = tmp_path / "reports/pipeline/summary.txt"
    report.parent.mkdir(parents=True)
    report.write_text("PASS   test\ncommit 0123456789ab: PIPELINE SUCCEEDED\n", encoding="utf-8")
    client = create_console(tmp_path).test_client()
    local = client.get("/api/console/snapshot/local").json
    archive = client.get("/api/console/snapshot/archive").json
    assert local["pipeline"]["status"] == "missing"
    assert local["pipeline"]["data"] is None
    assert archive["pipeline"]["data"]["commit"] == "0123456789ab"
    assert archive["pipeline"]["source"] == "reports/pipeline/summary.txt"
    report.write_text("unreadable", encoding="utf-8")
    assert client.get("/api/console/snapshot/archive").json["pipeline"]["status"] == "invalid"


def test_archive_totals_match_project_evidence():
    client = create_console(Path(__file__).resolve().parents[2]).test_client()
    archive = client.get("/api/console/snapshot/archive").json
    for key in ("sourceGate", "imageGate", "appTests", "gateTests", "beforeAudit", "afterAudit", "alerts",
                "clusterChecks", "imageRef", "sourceControls", "imageControl"):
        assert archive[key]["status"] == "available", key
    for key in ("beforeAudit", "afterAudit"):
        audit = archive[key]["data"]
        assert sum(audit["totals"].values()) == len(audit["checks"])
    assert archive["sourceGate"]["data"]["degraded"] is True


def test_gate_and_alert_endpoints_exclude_sensitive_raw_fields(tmp_path):
    gate = tmp_path / ".run/source-scanning/gate-source.json"
    gate.parent.mkdir(parents=True)
    gate.write_text(json.dumps({"stage": "source", "verdict": "BLOCKED", "degraded": False, "errors": [],
                                "findings": [{"tool": "gitleaks", "rule": "fixture", "action": "BLOCK",
                                              "severity": "SECRET", "detail": "private", "path": "private"}]}),
                    encoding="utf-8")
    alert = tmp_path / ".run/demo-live/runtime-detection/alerts.jsonl"
    alert.parent.mkdir(parents=True)
    alert.write_text('startup banner\n{"rule":"App Shell Spawned","priority":"Warning",'
                     '"time":"2026-12-10T16:58:26.000000012Z","output":"private"}\n{', encoding="utf-8")
    client = create_console(tmp_path).test_client()
    body = client.get("/api/console/snapshot/local")
    assert b"private" not in body.data
    assert body.json["sourceGate"]["data"]["counts"]["BLOCK"] == 1
    assert body.json["alerts"]["data"]["ignoredLines"] == 2
    assert body.json["alerts"]["data"]["events"][0]["rule"] == "App Shell Spawned"


def test_alert_window_is_bounded():
    line = b'{"rule":"A","priority":"Warning","time":"2026-12-10T16:58:26Z"}\n'
    sample = parse_alerts(line * (ALERT_LIMIT + 1), False)
    assert sample["limited"]
    assert len(sample["events"]) == ALERT_LIMIT


def test_health_reports_real_http_results(tmp_path):
    class Probe(BaseHTTPRequestHandler):
        status = 200

        def do_GET(self):
            assert self.path == "/healthz"
            self.send_response(self.status)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

    with HTTPServer(("127.0.0.1", 0), Probe) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        client = create_console(tmp_path, server.server_port).test_client()
        try:
            assert client.get("/api/console/health").json["state"] == "healthy"
            Probe.status = 503
            result = client.get("/api/console/health").json
            assert result["state"] == "unexpected" and result["httpStatus"] == 503
        finally:
            server.shutdown()
            worker.join()
    assert client.get("/api/console/health").json["state"] == "unreachable"
