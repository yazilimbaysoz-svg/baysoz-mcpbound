# Architecture — baysoz-mcpbound

**Author:** Baysöz Labs (baysozlabs@proton.me)

## Overview
`baysoz-mcpbound` is a single-process offline CLI/library that scans MCP/tool JSON manifests and emits deterministic findings.

```text
                    +-------------------+
  manifest/dir ---> | loader.py         |  discover + parse JSON
                    +---------+---------+
                              |
                              v
                    +-------------------+
                    | analyzer.py       |  rules: poisoning, schema, server config
                    +---------+---------+
                              |
                              v
                    +-------------------+
                    | model.py          |  Finding / ScanReport
                    +---------+---------+
                              |
                              v
                    +-------------------+
                    | report.py         |  text / json / sarif 2.1.0
                    +---------+---------+
                              |
                              v
                    +-------------------+
                    | cli.py / engine.py|  arg parsing, exit codes
                    +-------------------+
```

## Modules
- `model.py`: dataclasses for findings and reports; severity ordering and SARIF level mapping.
- `loader.py`: reads JSON, discovers common MCP config filenames (`mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, etc.) recursively for `*mcp*.json`.
- `analyzer.py`: rule engine.
  - Tool metadata: prompt-injection patterns, hidden Unicode/bidi/control chars, dangerous tool names, missing/loose schemas, dangerous free-form args.
  - Server config: shell wrappers (`bash -c`), unpinned package runners (`npx/uvx` without exact version), remote URL args, HTTP endpoints, embedded credentials, hardcoded secrets, wildcard auto-approve.
  - Manifest-shape support: `tools[]`, `functions[]`, OpenAI `{"type":"function","function":{...}}`, `mcpServers{}`, `servers`.
- `engine.py`: orchestrates discovery/load/analyze into a `ScanReport`.
- `report.py`: renders deterministic text/JSON/SARIF.
- `cli.py`: `mcpbound scan` command, `--format`, `--fail-on`, `--output`.

## Rule IDs
- `MCP000` info: no MCP surface recognized.
- `MCP001-003` metadata hygiene.
- `MCP004` critical: hidden control/bidi chars.
- `MCP005` critical/high: prompt-injection/tool-poisoning indicators.
- `MCP006` low: oversized description.
- `MCP007-008,020-023` schema safety.
- `MCP010-012` dangerous capability exposure.
- `MCP030` duplicate tool name/shadowing.
- `MCP100-109` server launch/config risks.

## Trust Boundary
Input is untrusted JSON. The loader uses `json.loads` only (no YAML, no code execution). Analysis is pure string/structure inspection. No network, no subprocesses, no temp-file execution.

## Determinism
Rules are regex/structural and ordered. Output is stable for the same input. SARIF includes rule metadata and evidence.

## Extensibility
New rules are added as pure functions in `analyzer.py` with tests. The model is format-agnostic so future MCP schema versions can be mapped in `extract_tools`/`extract_servers`.
