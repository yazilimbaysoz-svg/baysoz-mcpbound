from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class LoadError(ValueError):
    pass


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LoadError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoadError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise LoadError(f"manifest root must be an object: {path}")
    return data


def discover_manifest_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise LoadError(f"target does not exist: {target}")
    candidates: list[Path] = []
    # common MCP config locations
    patterns = [
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "opencode.json",
        "opencode.jsonc",
        "mcp-manifest.json",
        "tools.json",
    ]
    for name in patterns:
        p = target / name
        if p.is_file():
            candidates.append(p)
    # also scan .cursor/mcp.json, .vscode/mcp.json, .claude/mcp.json
    for sub in [".cursor", ".vscode", ".claude", ".opencode"]:
        p = target / sub / "mcp.json"
        if p.is_file():
            candidates.append(p)
    # recursive search for *mcp*.json (bounded depth by glob)
    for p in sorted(target.rglob("*mcp*.json")):
        if p.is_file() and p not in candidates and ".venv" not in p.parts and "node_modules" not in p.parts:
            candidates.append(p)
    # dedupe preserve order
    seen: set[Path] = set()
    out: list[Path] = []
    for p in candidates:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            out.append(p)
    return out
