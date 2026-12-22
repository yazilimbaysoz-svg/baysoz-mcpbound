# Security Policy — baysoz-mcpbound

**Maintained by:** Baysöz Labs (baysozlabs@proton.me)

## Scope
baysoz-mcpbound is a defensive static analysis tool. It reads untrusted JSON manifests and reports risky patterns. It does **not** execute MCP servers, does **not** make network calls, and does **not** invoke LLMs.

## Supported Versions
| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a Vulnerability
Please report vulnerabilities privately to **Baysöz Labs** at `baysozlabs@proton.me`.
Include:
- affected version/commit
- reproduction input (sanitized)
- impact assessment
- suggested fix if available

We aim to acknowledge reports within 5 business days.

## Secure Development Notes
- No runtime dependencies.
- JSON parsed with stdlib `json`.
- No shell execution, no `eval`, no deserialization of code.
- Findings include evidence masking for detected secrets.
- CI enforces pytest, ruff (including Bandit-derived S rules), and Semgrep default rules.
