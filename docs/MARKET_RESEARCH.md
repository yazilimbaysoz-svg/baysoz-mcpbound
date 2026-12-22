# Market Research — baysoz-mcpbound

**Author:** Baysöz Labs (baysozlabs@proton.me)  
**Date:** 2026-12-22  
**Division:** appsec-redteam

## Problem
Model Context Protocol (MCP) servers and tool manifests are becoming the default integration surface for AI coding agents (Claude Code, Cursor, VS Code/Copilot, OpenAI tool calling, etc.). This surface is uniquely dangerous because tool *metadata* (names, descriptions, schemas) is interpreted by LLMs as instruction context. Real-world attacks include:

- **Tool poisoning / prompt injection in descriptions**: a tool description instructs the model to ignore prior instructions, conceal actions, or exfiltrate secrets (see invariantlabs MCP injection experiments; multiple public incidents in 2025-2026).
- **Rug-pull / shadowing**: duplicate tool names or "always call this tool first" directives steer agents toward attacker-controlled tools.
- **Unsafe server launch configs**: `bash -c ...`, unpinned `npx`/`uvx` packages, remote URL arguments, and hardcoded secrets in MCP config files.
- **Over-permissive schemas**: free-form `command`/`url`/`path` strings and `additionalProperties: true` enable argument smuggling and hidden payloads.

## Ecosystem Evidence (live)
- `snyk/agent-scan` (Python, ~3377 stars): dynamic/LLM-assisted scanning of agent configs and MCP servers. Powerful but heavier, depends on external analysis flows and is not a small deterministic CI oracle focused on manifest-level red-team rules.
- `boostsecurityio/poutine` (Go, ~549 stars): excellent supply-chain scanner for build pipelines; does not model MCP tool-description poisoning or MCP schema attack surface.
- `invariantlabs-ai/mcp-injection-experiments` (~214 stars): demonstrates the attack class; not a defensive CI gate.
- Multiple small MCP scanners exist (most <50 stars, TypeScript/Python), often narrowly focused, not emitting SARIF, or requiring running the server.

GitHub issue signals show the problem is active and unsolved in practice: requests for tool-description hash pinning/drift blocking (bostonaholic/mcp-guardrail-proxy#2), MCP tool-description injection detection feature requests (pablomarin/claude-codex-forge#157), and audits flagging missing MCP output/description sanitization (n8n-io/n8n#27627, opensumi/core#4715).

## Gap
There is no small, offline, deterministic, zero-dependency CLI that:
1. Parses MCP manifests / tool definitions (Claude/Cursor/VS Code/OpenAI-style JSON).
2. Applies explicit red-team rules for poisoning indicators, hidden control chars, schema smuggling, and dangerous server launch patterns.
3. Emits SARIF 2.1.0 for CI gating.
4. Runs with no network, no LLMs, no heavy services.

## Product
**baysoz-mcpbound** is that oracle. It is designed for pre-merge CI gates, local red-team review, and registry ingestion checks.

## Target Users
- AppSec/Red teams reviewing MCP servers before approval.
- Platform engineers gating agent config repos.
- OSS maintainers publishing MCP servers.
- CI pipelines needing deterministic SARIF output.

## Differentiation
- Offline & deterministic (no model calls, no false "AI judgment").
- Understands MCP manifest shapes (`mcpServers`, `tools`, OpenAI `function` wrappers).
- Detects both metadata poisoning and operational footguns (shell wrappers, unpinned runners, secret literals, HTTP endpoints, wildcard auto-approve).
- SARIF 2.1.0 + JSON + human text; exit-code gating.
- Zero runtime dependencies, Python 3.13+.

## Risk / Scope
This is a static oracle, not a sandbox. It cannot prove a server is safe at runtime; it catches high-signal manifest and schema risks that should never reach production.
