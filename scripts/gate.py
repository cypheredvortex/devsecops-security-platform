#!/usr/bin/env python3
"""Release gate. Reads scanner reports, applies the policy, exits 0 (PASS), 1 (BLOCKED) or 2 (ERROR).

Fail-closed: a missing, unreadable or incomplete report is an ERROR, never a pass.
"""
import argparse
import datetime as dt
import fnmatch
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXCEPTION_FIELDS = {"id", "tool", "rule", "path", "reason", "approved_by", "expires"}


class ScanError(Exception):
    pass


def load_report(directory, name, ok_codes=(0,)):
    report, status = directory / f"{name}.json", directory / f"{name}.exit"
    if not status.is_file():
        raise ScanError(f"{name}: scanner did not run (no exit status)")
    code = int(status.read_text().strip() or -1)
    if code not in ok_codes:
        raise ScanError(f"{name}: scanner failed with exit code {code} (see {name}.log)")
    if not report.is_file() or report.stat().st_size == 0:
        raise ScanError(f"{name}: report missing or empty")
    try:
        return json.loads(report.read_text())
    except json.JSONDecodeError as exc:
        raise ScanError(f"{name}: report is not valid JSON ({exc})") from exc


def finding(tool, rule, path, severity, detail, action):
    return dict(tool=tool, rule=rule, path=path, severity=severity, detail=detail, action=action)


def action_for(rules, severity):
    if severity in rules["block"]:
        return "BLOCK"
    if severity in rules["warn"]:
        return "WARN"
    return "BLOCK"  # unknown classification: fail closed


def semgrep(directory, policy):
    data = load_report(directory, "semgrep")
    if data.get("errors"):
        raise ScanError(f"semgrep: {len(data['errors'])} analysis error(s), scan incomplete")
    if not data.get("paths", {}).get("scanned"):
        raise ScanError("semgrep: no files were scanned")
    for r in data["results"]:
        sev = r["extra"]["severity"]
        yield finding("semgrep", r["check_id"].split(".")[-1], r["path"], sev,
                      f"line {r['start']['line']}: {r['extra']['message']}", action_for(policy["semgrep"], sev))


def gitleaks(directory, _policy):
    for name in ("gitleaks-tree", "gitleaks-history"):
        data = load_report(directory, name)
        if not isinstance(data, list):
            raise ScanError(f"{name}: expected a list of findings")
        for r in data:
            # The secret value itself is never copied into gate output.
            yield finding("gitleaks", r["RuleID"], r["File"], "SECRET",
                          f"line {r['StartLine']} {r.get('Commit', '')[:8]}".strip(), "BLOCK")


def trivy(data, tool, vuln_rules, mis_rules, block_unfixed=True):
    if "SchemaVersion" not in data:
        raise ScanError(f"{tool}: not a Trivy report")
    for res in data.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            act = action_for(vuln_rules, v["Severity"])
            if act == "BLOCK" and not block_unfixed and not v.get("FixedVersion"):
                act = "WARN"
            yield finding(tool, v["VulnerabilityID"], target, v["Severity"],
                          f"{v['PkgName']} {v['InstalledVersion']} fixed in {v.get('FixedVersion') or 'none'}", act)
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "FAIL":
                yield finding(tool, m["ID"], target, m["Severity"], m["Title"], action_for(mis_rules, m["Severity"]))
        for s in res.get("Secrets") or []:
            yield finding(tool, s["RuleID"], target, "SECRET", f"line {s.get('StartLine')}", "BLOCK")


def check_trivy_image(data, name, image_id):
    metadata = data.get("Metadata", {})
    if data.get("ArtifactType") != "container_image" or metadata.get("ImageID") != image_id:
        raise ScanError(f"{name}: report does not identify the built image")
    if name == "trivy-image-vuln":
        require_inventory(data, name, "os-pkgs", "OS")
        require_inventory(data, name, "lang-pkgs", "Python", package_type="python-pkg")


def require_inventory(data, name, package_class, label, package_type=None):
    for result in data.get("Results") or []:
        if (result.get("Class") == package_class and result.get("Packages")
                and (package_type is None or result.get("Type") == package_type)):
            return
    raise ScanError(f"{name}: missing {label} package inventory")


def image_config(directory, policy, image_id):
    name = "trivy-image-config"
    data = load_report(directory, name)
    check_trivy_image(data, name, image_id)
    yield from trivy(data, name, policy["image"], policy["misconfig"])


def pip_audit(directory, name):
    data = load_report(directory, name, ok_codes=(0, 1))
    deps = data.get("dependencies")
    if not deps:
        raise ScanError(f"{name}: no dependencies were audited")
    skipped = [d["name"] for d in deps if "skip_reason" in d]
    if skipped:
        raise ScanError(f"{name}: dependencies could not be audited: {', '.join(skipped)}")
    for d in deps:
        for v in d["vulns"]:
            # pip-audit publishes no severity, so every known vulnerability blocks.
            yield finding("pip-audit", v["id"], d["name"], "UNRATED",
                          f"{d['name']} {d['version']} fixed in {', '.join(v['fix_versions']) or 'none'}", "BLOCK")


def dependency_scan(directory, trivy_name, audit_name, rules, policy, degraded, notes,
                    block_unfixed=True, image_id=None):
    """Check findings from both tools. An explicit degraded run can proceed without Trivy."""
    try:
        data = load_report(directory, trivy_name)
        if image_id is not None:
            check_trivy_image(data, trivy_name, image_id)
        elif trivy_name == "trivy-deps":
            require_inventory(data, trivy_name, "lang-pkgs", "Python", package_type="pip")
        yield from trivy(data, trivy_name, rules, policy["misconfig"], block_unfixed)
    except ScanError as exc:
        if not degraded:
            raise
        notes.append(f"DEGRADED: {exc}. Used pip-audit (Python packages only). "
                     "Operating-system package CVEs were NOT checked.")
    yield from pip_audit(directory, audit_name)


def load_exceptions(path, policy, notes):
    today = dt.date.today()
    valid = []
    for e in json.loads(path.read_text()):
        missing = EXCEPTION_FIELDS - {k for k, v in e.items() if v}
        if missing:
            raise ScanError(f"exception {e.get('id', '?')}: missing fields {sorted(missing)}")
        expires = dt.date.fromisoformat(e["expires"])
        if expires < today:
            notes.append(f"exception {e['id']} expired on {expires}: ignored")
        elif (expires - today).days > policy["exceptions"]["max_validity_days"]:
            notes.append(f"exception {e['id']} exceeds the maximum validity: ignored")
        else:
            valid.append(e)
    return valid


def evaluate(stage, directory, policy, exceptions_file, degraded):
    findings, errors, notes = [], [], []
    image_id = None
    if stage == "source":
        checks = [
            lambda: semgrep(directory, policy),
            lambda: gitleaks(directory, policy),
            lambda: dependency_scan(directory, "trivy-deps", "pip-audit-source",
                                    policy["dependencies"], policy, degraded, notes),
            lambda: trivy(load_report(directory, "trivy-config"), "trivy-config",
                          policy["dependencies"], policy["misconfig"]),
        ]
    else:
        try:
            image_id = (directory.parent / "pipeline" / "image.id").read_text().strip()
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                raise ValueError("expected a sha256 image ID")
        except (OSError, ValueError) as exc:
            errors.append(f"cannot identify the built image: {exc}")
        checks = [
            lambda: dependency_scan(directory, "trivy-image-vuln", "pip-audit-image", policy["image"],
                                    policy, degraded, notes, policy["image"]["block_unfixed"], image_id),
            lambda: image_config(directory, policy, image_id),
        ]
    for check in checks:
        try:
            findings.extend(check())
        except ScanError as exc:
            errors.append(str(exc))
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"unexpected report structure: {exc!r}")
    try:
        exceptions = load_exceptions(exceptions_file, policy, notes)
    except (ScanError, ValueError, OSError) as exc:
        errors.append(str(exc))
        exceptions = []
    for f in findings:
        for e in exceptions:
            if (f["action"] == "BLOCK" and f["severity"] != "SECRET"
                    and e["tool"] == f["tool"] and e["rule"] == f["rule"]
                    and fnmatch.fnmatch(f["path"], e["path"])):
                f["action"] = "EXCEPTED"
                f["exception"] = e["id"]
    blocked = [f for f in findings if f["action"] == "BLOCK"]
    verdict = "ERROR" if errors else "BLOCKED" if blocked else "PASS"
    result = dict(stage=stage, verdict=verdict, degraded=any(n.startswith("DEGRADED") for n in notes),
                  errors=errors, notes=notes, findings=findings)
    if stage == "image":
        result["image_id"] = image_id
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", choices=["source", "image"])
    p.add_argument("reports", type=pathlib.Path)
    p.add_argument("--policy", type=pathlib.Path, default=ROOT / "security/policies/policy.json")
    p.add_argument("--exceptions", type=pathlib.Path, default=ROOT / "security/policies/exceptions.json")
    p.add_argument("--allow-degraded", action="store_true")
    a = p.parse_args()
    result = evaluate(a.stage, a.reports, json.loads(a.policy.read_text()), a.exceptions, a.allow_degraded)
    (a.reports / f"gate-{a.stage}.json").write_text(json.dumps(result, indent=2))
    print(f"\n=== SECURITY GATE ({a.stage}): {result['verdict']} ===")
    for line in result["errors"]:
        print(f"  ERROR    {line}")
    for line in result["notes"]:
        print(f"  NOTE     {line}")
    for f in result["findings"]:
        print(f"  {f['action']:<8} {f['tool']:<18} {f['severity']:<8} {f['rule']}  {f['path']}  {f['detail'][:80]}")
    counts = {k: sum(f["action"] == k for f in result["findings"]) for k in ("BLOCK", "WARN", "EXCEPTED")}
    print(f"  totals: {counts}")
    return {"PASS": 0, "BLOCKED": 1, "ERROR": 2}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
