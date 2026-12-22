from __future__ import annotations

import json
from typing import Any

from . import __version__
from .model import SARIF_LEVEL, SEVERITY_ORDER, ScanReport


def render_text(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append("baysoz-mcpbound - MCP manifest attack-surface oracle")
    lines.append("Built by Baysöz Labs (baysozlabs@proton.me)")
    lines.append(f"Target: {report.target}")
    lines.append(f"Tools scanned: {report.tools_scanned}  Servers scanned: {report.servers_scanned}")
    if report.errors:
        lines.append(f"Errors: {len(report.errors)}")
        for e in report.errors:
            lines.append(f"  [ERROR] {e}")
    counts = report.counts()
    summary = " ".join(f"{k}={v}" for k, v in counts.items() if v > 0) or "clean"
    lines.append(f"Findings: {len(report.findings)} ({summary})")
    for f in sorted(report.findings, key=lambda x: (SEVERITY_ORDER.get(x.severity, 99), x.rule_id, x.location)):
        lines.append(f"- [{f.severity.upper()}] {f.rule_id} {f.title} @ {f.location}")
        lines.append(f"  {f.message}")
        if f.evidence:
            lines.append(f"  evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"  fix: {f.remediation}")
    if not report.findings and not report.errors:
        lines.append("PASS: no findings.")
    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def _rule_descriptions(report: ScanReport) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for f in report.findings:
        if f.rule_id in seen:
            continue
        seen[f.rule_id] = {
            "id": f.rule_id,
            "name": f.rule_id,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.title},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
            "help": {"text": f.remediation or f.title},
            "properties": {"security-severity": _security_severity(f.severity)},
        }
    return list(seen.values())


def _security_severity(severity: str) -> str:
    return {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.0"}.get(severity, "0.0")


def render_sarif(report: ScanReport) -> str:
    results = []
    for f in report.findings:
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.message}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": report.target},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"name": f.location, "kind": "object"}],
            }],
            "properties": {
                "severity": f.severity,
                "evidence": f.evidence,
                "remediation": f.remediation,
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "baysoz-mcpbound",
                    "version": __version__,
                    "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-mcpbound",
                    "organization": "Baysöz Labs",
                    "rules": _rule_descriptions(report),
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "properties": {"attribution": "Baysöz Labs <baysozlabs@proton.me>"},
            }],
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
