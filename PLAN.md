# Plan — baysoz-mcpbound

**Author:** Baysöz Labs (baysozlabs@proton.me)

## Scope
Deliver a production-ready offline MCP manifest/tool-definition security oracle for appsec-redteam use.

## Delivered
- [x] Market research and gap analysis.
- [x] Rule engine for tool-poisoning indicators, hidden chars, schema risks, server-config risks.
- [x] CLI with text/json/sarif output and CI fail threshold.
- [x] Tests covering clean/malicious manifests, server configs, OpenAI wrappers, dir scanning, SARIF.
- [x] CI workflow, lint/security gates, docs, MIT license.

## Future (non-blocking)
- Optional JSON Schema validation for official MCP schema versions.
- Policy allowlists for known-safe tools/servers.
- Baseline suppression file for controlled exceptions.
- STIX/Markdown report modes.
