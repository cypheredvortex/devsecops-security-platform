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
SOURCE_PACKAGES = {"Class": "lang-pkgs", "Type": "pip", "Packages": [{"Name": "p"}]}
EMPTY_PIP_AUDIT = {"dependencies": [{"name": "p", "version": "1", "vulns": []}]}


def write(d, name, data, code=0):
    (d / f"{name}.json").write_text(json.dumps(data))
    (d / f"{name}.exit").write_text(str(code))


@pytest.fixture()
def clean(tmp_path):
    write(tmp_path, "semgrep", {"results": [], "errors": [], "paths": {"scanned": ["a.py"]}})
    write(tmp_path, "gitleaks-tree", [])
    write(tmp_path, "gitleaks-history", [])
    write(tmp_path, "trivy-deps", {**EMPTY_TRIVY, "Results": [SOURCE_PACKAGES]})
    write(tmp_path, "trivy-config", EMPTY_TRIVY)
    write(tmp_path, "pip-audit-source", EMPTY_PIP_AUDIT)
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


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])
def test_source_dependencies_block_at_every_severity(clean, severity):
    write(clean, "trivy-deps", {"SchemaVersion": 2, "Results": [{**SOURCE_PACKAGES, "Target": "r.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-0000-0000", "Severity": severity, "PkgName": "p", "InstalledVersion": "1"}]}]})
    assert run(clean)["verdict"] == "BLOCKED"


@pytest.mark.parametrize("break_it", [
    lambda d: (d / "semgrep.json").unlink(),
    lambda d: (d / "semgrep.exit").unlink(),
    lambda d: (d / "semgrep.json").write_text("{truncated"),
    lambda d: (d / "semgrep.json").write_text(""),
    lambda d: (d / "gitleaks-history.exit").write_text("126"),
    lambda d: write(d, "semgrep", {"results": [], "errors": [{"m": 1}], "paths": {"scanned": ["a"]}}),
    lambda d: write(d, "semgrep", {"results": [], "errors": [], "paths": {"scanned": []}}),
    lambda d: write(d, "gitleaks-tree", {}),
    lambda d: write(d, "trivy-deps", {}, 1),
    lambda d: write(d, "trivy-deps", EMPTY_TRIVY),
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
    write(clean, "semgrep", {"errors": [], "paths": {"scanned": ["x.py"]}, "results": [
        {"check_id": "risk", "path": "x.py", "start": {"line": 1},
         "extra": {"severity": "WARNING", "message": "Risk detected"}}]})
    (clean / "exc.json").write_text(json.dumps([{
        "id": "E1", "tool": "semgrep", "rule": "risk", "path": "x.py", "reason": "test", "approved_by": "lead",
        "expires": str(dt.date.today() + dt.timedelta(days=days))}]))
    assert run(clean)["verdict"] == verdict


def test_incomplete_exception_is_an_error(clean):
    (clean / "exc.json").write_text(json.dumps([{"id": "E1", "tool": "gitleaks"}]))
    assert run(clean)["verdict"] == "ERROR"


def test_plaintext_secret_cannot_be_excepted(clean):
    leak(clean)
    (clean / "exc.json").write_text(json.dumps([{
        "id": "E1", "tool": "gitleaks", "rule": "aws", "path": "x.py", "reason": "test",
        "approved_by": "lead", "expires": str(dt.date.today()),
    }]))
    assert run(clean)["verdict"] == "BLOCKED"


def test_pip_audit_finding_blocks_with_a_clean_trivy_scan(clean):
    write(clean, "pip-audit-source", {"dependencies": [{"name": "p", "version": "1", "vulns": [
        {"id": "CVE-0000-0000", "fix_versions": []}]}]}, 1)
    verdict = run(clean)
    assert verdict["verdict"] == "BLOCKED"
    assert verdict["degraded"] is False


@pytest.fixture()
def image_reports(tmp_path):
    reports = tmp_path / "image-scanning"
    reports.mkdir()
    pipeline = tmp_path / "pipeline"
    pipeline.mkdir()
    image_id = "sha256:" + "a" * 64
    (pipeline / "image.id").write_text(image_id)
    (reports / "exc.json").write_text("[]")
    data = {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"ImageID": image_id}}
    write(reports, "trivy-image-config", data)
    write(reports, "pip-audit-image", EMPTY_PIP_AUDIT)
    return reports, data


def test_image_gate_blocks_low_unfixed_vulnerability(image_reports):
    reports, data = image_reports
    os_result = {"Class": "os-pkgs", "Target": "test image", "Packages": [{"Name": "base"}]}
    python_result = {**SOURCE_PACKAGES, "Type": "python-pkg"}
    write(reports, "trivy-image-vuln", {**data, "Results": [os_result, python_result]})
    result = gate.evaluate("image", reports, POLICY, reports / "exc.json", False)
    assert result["verdict"] == "PASS"
    assert result["image_id"] == data["Metadata"]["ImageID"]
    os_result["Vulnerabilities"] = [{"VulnerabilityID": "CVE-0000-0000", "Severity": "LOW",
                                    "PkgName": "base", "InstalledVersion": "1"}]
    write(reports, "trivy-image-vuln", {**data, "Results": [os_result, python_result]})
    assert gate.evaluate("image", reports, POLICY, reports / "exc.json", False)["verdict"] == "BLOCKED"


def test_image_gate_requires_coverage_and_matches_build(image_reports):
    reports, data = image_reports
    write(reports, "trivy-image-vuln", data)
    write(reports, "trivy-image-config", {**data, "Metadata": {"ImageID": "sha256:" + "b" * 64}})
    result = gate.evaluate("image", reports, POLICY, reports / "exc.json", False)
    assert result["verdict"] == "ERROR"
    assert any("missing OS package inventory" in error for error in result["errors"])
    assert any("does not identify the built image" in error for error in result["errors"])
