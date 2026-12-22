# Changelog

All notable changes to **baysoz-mcpbound** by Baysöz Labs (baysozlabs@proton.me) are documented here.

## [0.1.0] - 2026-12-22
### Added
- Initial release of baysoz-mcpbound.
- MCP manifest discovery and JSON loading.
- Tool-poisoning/prompt-injection detection rules (instruction override, concealment, exfiltration, hidden control/bidi chars).
- Tool schema safety checks (missing schema, additionalProperties, dangerous free-form args, duplicate names).
- MCP server config checks (shell wrappers, unpinned runners, remote URL args, plaintext HTTP, embedded creds, hardcoded secrets, wildcard auto-approve).
- Text, JSON, and SARIF 2.1.0 report outputs.
- CLI `scan` command with `--fail-on` CI gating.
- Pytest suite and CI workflow.
