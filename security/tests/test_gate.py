import datetime as dt
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gate  # noqa: E402

POLICY = json.loads((ROOT / "security/policies/policy.json").read_text())
EMPTY_TRIVY = {"SchemaVersion": 2, "Results": []}


def write(d, name, data, code=0):
    (d / f"{name}.json").write_text(json.dumps(data))
    (d / f"{name}.exit").write_text(str(code))


@pytest.fixture()
def clean(tmp_path):
    write(tmp_path, "semgrep", {"results": [], "errors": [], "paths": {"scanned": ["a.py"]}})
    write(tmp_path, "gitleaks-tree", [])
    write(tmp_path, "gitleaks-history", [])
    write(tmp_path, "trivy-deps", EMPTY_TRIVY)
    write(tmp_path, "trivy-config", EMPTY_TRIVY)
    (tmp_path / "exc.json").write_text("[]")
    return tmp_path


def run(d, degraded=False):
    return gate.evaluate("source", d, POLICY, d / "exc.json", degraded)


def leak(d):
    write(d, "gitleaks-tree", [{"RuleID": "aws", "File": "x.py", "StartLine": 1}])


def test_clean_passes(clean):
    assert run(clean)["verdict"] == "PASS"


def test_secret_blocks(clean):
    leak(clean)
    assert run(clean)["verdict"] == "BLOCKED"


@pytest.mark.parametrize("severity,verdict", [("CRITICAL", "BLOCKED"), ("HIGH", "BLOCKED"), ("MEDIUM", "PASS")])
def test_vulnerability_threshold(clean, severity, verdict):
    write(clean, "trivy-deps", {"SchemaVersion": 2, "Results": [{"Target": "r.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-0000-0000", "Severity": severity, "PkgName": "p", "InstalledVersion": "1"}]}]})
    assert run(clean)["verdict"] == verdict


@pytest.mark.parametrize("break_it", [
    lambda d: (d / "semgrep.json").unlink(),
    lambda d: (d / "semgrep.exit").unlink(),
    lambda d: (d / "semgrep.json").write_text("{truncated"),
    lambda d: (d / "semgrep.json").write_text(""),
    lambda d: (d / "gitleaks-history.exit").write_text("126"),
    lambda d: write(d, "semgrep", {"results": [], "errors": [{"m": 1}], "paths": {"scanned": ["a"]}}),
    lambda d: write(d, "semgrep", {"results": [], "errors": [], "paths": {"scanned": []}}),
    lambda d: write(d, "trivy-deps", {}, 1),
])
def test_scanner_failures_are_never_a_pass(clean, break_it):
    break_it(clean)
    assert run(clean)["verdict"] == "ERROR"


def test_degraded_mode_is_opt_in_and_still_blocks(clean):
    write(clean, "trivy-deps", {}, 1)
    write(clean, "pip-audit-source", {"dependencies": [{"name": "flask", "version": "1", "vulns": []}]})
    assert run(clean)["verdict"] == "ERROR"
    assert run(clean, degraded=True)["verdict"] == "PASS" and run(clean, degraded=True)["degraded"]
    write(clean, "pip-audit-source", {"dependencies": [
        {"name": "flask", "version": "0", "vulns": [{"id": "X", "fix_versions": []}]}]}, 1)
    assert run(clean, degraded=True)["verdict"] == "BLOCKED"


@pytest.mark.parametrize("days,verdict", [(30, "PASS"), (-1, "BLOCKED"), (400, "BLOCKED")])
def test_exception_validity(clean, days, verdict):
    leak(clean)
    (clean / "exc.json").write_text(json.dumps([{
        "id": "E1", "tool": "gitleaks", "rule": "aws", "path": "x.py", "reason": "test", "approved_by": "lead",
        "expires": str(dt.date.today() + dt.timedelta(days=days))}]))
    assert run(clean)["verdict"] == verdict


def test_incomplete_exception_is_an_error(clean):
    (clean / "exc.json").write_text(json.dumps([{"id": "E1", "tool": "gitleaks"}]))
    assert run(clean)["verdict"] == "ERROR"
