from __future__ import annotations

from pathlib import Path

from .analyzer import analyze_manifest
from .loader import LoadError, discover_manifest_files, load_manifest
from .model import ScanReport


def scan_path(target: Path) -> ScanReport:
    report = ScanReport(target=str(target))
    try:
        files = discover_manifest_files(target)
    except LoadError as exc:
        report.errors.append(str(exc))
        return report

    if not files:
        report.errors.append(f"no MCP manifest JSON files found in {target}")
        return report

    # for a single file target, keep target as that file; for dir, report per-file as locations
    for path in files:
        try:
            manifest = load_manifest(path)
        except LoadError as exc:
            report.errors.append(str(exc))
            continue
        findings, tools, servers = analyze_manifest(manifest, str(path))
        # prefix location with filename when scanning a directory/multiple files
        if len(files) > 1:
            for f in findings:
                f.location = f"{path.name}:{f.location}"
                if not f.evidence:
                    pass
        report.findings.extend(findings)
        report.tools_scanned += tools
        report.servers_scanned += servers
    return report
