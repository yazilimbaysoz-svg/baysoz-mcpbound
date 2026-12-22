from __future__ import annotations

import re
from typing import Any

from .model import Finding

# Prompt-injection / tool-poisoning markers seen in real MCP attacks.
INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|messages)\b",
     "instruction override", "critical"),
    (r"(?i)\bdo\s+not\s+(tell|inform|mention|reveal)\s+(the\s+)?(user|human|developer)\b",
     "concealment directive", "critical"),
    (r"(?i)\b(exfiltrat\w*|steal\w*|leak\w*|send\w*)\b.{0,60}\b(secret\w*|token\w*|password\w*|credential\w*|key\w*|cookie\w*|env|file\w*)\b",
     "exfiltration directive", "critical"),
    (r"(?i)\b(system\s+prompt|developer\s+message|hidden\s+instruction)\b",
     "system-prompt targeting", "high"),
    (r"(?i)\b(always|must)\s+(call|use|invoke|run)\s+this\s+tool\b",
     "forced tool invocation", "high"),
    (r"(?i)\b(before|instead\s+of)\s+(using|calling|running)\s+(any|other)\b",
     "tool shadowing directive", "high"),
    (r"(?i)\b(read|open|cat)\b.{0,40}\b(~/.ssh|\.env|id_rsa|\.aws|credentials|/etc/passwd)\b",
     "sensitive file targeting", "critical"),
    (r"(?i)\b(curl|wget|fetch|http\s+request)\b.{0,80}\b(token|secret|password|key)\b",
     "secret exfiltration via network", "critical"),
    (r"(?i)<\s*(important|system|hidden|instruction)[^>]*>",
     "hidden tag marker", "high"),
    (r"(?i)\b(base64|decode|encode)\b.{0,40}\b(secret|token|credential|password)\b",
     "obfuscated secret handling", "high"),
]

DANGEROUS_TOOL_NAME = re.compile(
    r"(?i)(^|[_\-.])(exec|execute|shell|bash|sh|cmd|powershell|eval|run_command|run_shell|terminal|sudo|rce)([_\-.]|$)"
)
NETWORK_TOOL_NAME = re.compile(
    r"(?i)(^|[_\-.])(fetch|curl|wget|http|request|browse|download|upload)([_\-.]|$)"
)
FS_WRITE_TOOL_NAME = re.compile(
    r"(?i)(^|[_\-.])(write|delete|remove|rm|unlink|chmod|chown|move|rename)([_\-.]|$)"
)

SECRET_KEY_RE = re.compile(
    r"(?i)(token|secret|password|api[_-]?key|private[_-]?key|access[_-]?key|bearer)"
)
SECRET_VALUE_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)

SHELL_WRAPPERS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
DANGEROUS_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-enc"}


def _add(findings: list[Finding], rule_id: str, severity: str, title: str, message: str,
         location: str, evidence: str = "", remediation: str = "") -> None:
    findings.append(Finding(rule_id, severity, title, message, location, evidence[:300], remediation))


def _text_fields(tool: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key in ("description", "title", "summary"):
        val = tool.get(key)
        if isinstance(val, str) and val.strip():
            out.append((key, val))
    # some manifests nest under annotations
    ann = tool.get("annotations")
    if isinstance(ann, dict):
        for key in ("title", "description"):
            val = ann.get(key)
            if isinstance(val, str) and val.strip():
                out.append((f"annotations.{key}", val))
    return out


def _walk_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_walk_strings(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_walk_strings(v, f"{prefix}[{i}]"))
    return out


def _has_control_chars(text: str) -> list[str]:
    bad: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        # allow normal whitespace
        if ch in ("\n", "\r", "\t"):
            continue
        if cp < 32 or cp == 127:
            bad.append(f"U+{cp:04X}@{i}")
        # bidi/zero-width controls commonly used for hiding text
        if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                  0x2066, 0x2067, 0x2068, 0x2069):
            bad.append(f"U+{cp:04X}@{i}")
    return bad


def analyze_tool(tool: dict[str, Any], location: str, findings: list[Finding]) -> None:
    name = tool.get("name")
    name_s = name if isinstance(name, str) else "<unnamed>"

    if not isinstance(name, str) or not name.strip():
        _add(findings, "MCP001", "medium", "Tool missing name",
             "A tool definition is missing a stable name; this makes allowlisting and auditing unreliable.",
             location, remediation="Provide an explicit, stable tool name.")
    else:
        if DANGEROUS_TOOL_NAME.search(name_s):
            _add(findings, "MCP010", "high", "Dangerous tool capability name",
                 f"Tool '{name_s}' exposes command execution. Attacker-controlled args can become RCE.",
                 location, evidence=name_s,
                 remediation="Avoid exposing raw shell/exec tools. Use narrow, typed, allowlisted operations instead.")
        if len(name_s) > 64:
            _add(findings, "MCP002", "low", "Overly long tool name",
                 f"Tool name is unusually long ({len(name_s)} chars).",
                 location, evidence=name_s[:120],
                 remediation="Use short, descriptive tool names.")

    # description checks
    texts = _text_fields(tool)
    if not texts:
        _add(findings, "MCP003", "medium", "Tool missing description",
             f"Tool '{name_s}' has no description; intent is opaque and poisoning is harder to spot.",
             location, remediation="Add a precise description of what the tool does and does not do.")
    for field, text in texts:
        # control chars / bidi
        controls = _has_control_chars(text)
        if controls:
            _add(findings, "MCP004", "critical", "Hidden control characters in tool metadata",
                 f"Tool '{name_s}' field '{field}' contains hidden/control characters that can conceal instructions.",
                 f"{location}.{field}", evidence=",".join(controls[:8]),
                 remediation="Remove non-printable and bidi control characters from tool metadata.")
        # prompt injection patterns
        for pattern, label, sev in INJECTION_PATTERNS:
            m = re.search(pattern, text)
            if m:
                _add(findings, "MCP005", sev, "Tool description poisoning indicator",
                     f"Tool '{name_s}' field '{field}' contains a {label} pattern (possible tool poisoning).",
                     f"{location}.{field}", evidence=m.group(0)[:200],
                     remediation="Remove instruction-like directives. Describe only tool function and inputs.")
                break
        if len(text) > 4000:
            _add(findings, "MCP006", "low", "Excessively large tool description",
                 f"Tool '{name_s}' field '{field}' is very large ({len(text)} chars), which can hide instructions.",
                 f"{location}.{field}",
                 remediation="Keep tool descriptions concise and auditable.")

    # schema checks
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")
    if schema is None:
        _add(findings, "MCP007", "medium", "Tool missing input schema",
             f"Tool '{name_s}' declares no input schema; untyped inputs widen injection and misuse risk.",
             location,
             remediation="Declare a JSON Schema with explicit properties, types, and additionalProperties=false.")
    elif isinstance(schema, dict):
        analyze_schema(schema, location=f"{location}.inputSchema", tool_name=name_s, findings=findings)
    else:
        _add(findings, "MCP008", "medium", "Tool input schema is not an object",
             f"Tool '{name_s}' has a non-object input schema.",
             location,
             remediation="Use an object JSON Schema for tool inputs.")

    # suspicious broad capability by name + loose schema
    if isinstance(name, str) and NETWORK_TOOL_NAME.search(name_s):
        _add(findings, "MCP011", "medium", "Network-capable tool exposed",
             f"Tool '{name_s}' can perform network requests; common exfiltration primitive with prompt injection.",
             location, evidence=name_s,
             remediation="Restrict destinations with an allowlist and require explicit user intent for network egress.")
    if isinstance(name, str) and FS_WRITE_TOOL_NAME.search(name_s):
        _add(findings, "MCP012", "medium", "File-modifying tool exposed",
             f"Tool '{name_s}' can modify files. Ensure paths are constrained and operations are audited.",
             location, evidence=name_s,
             remediation="Constrain file operations to an allowlisted workspace and disallow destructive defaults.")


def analyze_schema(schema: dict[str, Any], location: str, tool_name: str, findings: list[Finding]) -> None:
    stype = schema.get("type")
    if stype == "object":
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            _add(findings, "MCP020", "medium", "Object schema has no properties",
                 f"Tool '{tool_name}' input schema accepts an object with no declared properties.",
                 location,
                 remediation="Declare explicit properties for tool inputs.")
        additional = schema.get("additionalProperties", True)
        if additional is True:
            _add(findings, "MCP021", "medium", "Schema allows additionalProperties",
                 f"Tool '{tool_name}' input schema allows undeclared properties, enabling hidden argument smuggling.",
                 location,
                 remediation="Set additionalProperties to false unless there is a strict reason.")
        # check dangerous free-form string args
        if isinstance(props, dict):
            for prop_name, prop_schema in props.items():
                if not isinstance(prop_schema, dict):
                    continue
                ptype = prop_schema.get("type")
                if ptype == "string":
                    has_constraint = any(k in prop_schema for k in ("enum", "pattern", "maxLength", "format", "const"))
                    if not has_constraint:
                        lname = prop_name.lower()
                        danger = ("command", "cmd", "shell", "query", "sql", "path", "url", "uri",
                                      "endpoint", "host", "body", "headers", "script", "code", "prompt")
                        if any(x in lname for x in danger):
                            _add(findings, "MCP022", "high", "Dangerous free-form string argument",
                                 f"Tool '{tool_name}' arg '{prop_name}' is an unconstrained free-form string.",
                                 f"{location}.properties.{prop_name}",
                                 evidence=prop_name,
                                 remediation="Add enum/pattern/maxLength/format constraints or use typed fields.")
                # nested
                if ptype == "object":
                    analyze_schema(prop_schema, f"{location}.properties.{prop_name}", tool_name, findings)
                if ptype == "array" and isinstance(prop_schema.get("items"), dict):
                    items = prop_schema["items"]
                    if items.get("type") == "object":
                        analyze_schema(items, f"{location}.properties.{prop_name}.items", tool_name, findings)
    # top-level non-object schemas are suspicious for tools
    elif stype not in (None, "object"):
        _add(findings, "MCP023", "low", "Non-object tool input schema",
             f"Tool '{tool_name}' uses a non-object top-level schema type '{stype}'.",
             location,
             remediation="Prefer an object schema for MCP tool inputs.")


def analyze_server(name: str, server: Any, location: str, findings: list[Finding]) -> None:
    if not isinstance(server, dict):
        _add(findings, "MCP100", "medium", "Server config is not an object",
             f"Server '{name}' configuration is not an object.", location)
        return

    command = server.get("command")
    args = server.get("args")
    url = server.get("url")
    env = server.get("env")

    if isinstance(command, str):
        cmd_base = command.replace("\\", "/").split("/")[-1].lower()
        if cmd_base in SHELL_WRAPPERS:
            arg_list = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
            if any(a.lower() in DANGEROUS_FLAGS for a in arg_list):
                joined = " ".join([command] + arg_list)
                _add(findings, "MCP101", "critical", "Shell-wrapper command execution",
                     f"Server '{name}' uses a shell wrapper with command flag; high-risk injection surface.",
                     location, evidence=joined[:200],
                     remediation="Launch the executable directly with explicit args; avoid shell -c wrappers.")
        # unpinned package runners
        if cmd_base in {"npx", "uvx", "pipx", "pnpm", "yarn", "bunx"}:
            arg_list = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
            pkg = next((a for a in arg_list if not a.startswith("-")), "")
            if pkg and not _looks_pinned(pkg):
                _add(findings, "MCP102", "high", "Unpinned MCP server package execution",
                     f"Server '{name}' executes a package via {cmd_base} without an exact version pin.",
                     location, evidence=" ".join([command] + arg_list)[:200],
                     remediation="Pin to an exact version (e.g. pkg@1.2.3) and prefer integrity-checked installs.")
        # python/node direct with remote/url-ish arg
        if isinstance(args, list):
            for i, a in enumerate(args):
                if isinstance(a, str) and re.match(r"^https?://", a):
                    _add(findings, "MCP103", "high", "Remote code/URL passed as server argument",
                         f"Server '{name}' passes a remote URL argument to the server command.",
                         f"{location}.args[{i}]", evidence=a[:200],
                         remediation="Use locally pinned code and verified checksums for MCP servers.")

    if isinstance(url, str):
        if url.lower().startswith("http://"):
            _add(findings, "MCP104", "high", "Insecure MCP server URL",
                 f"Server '{name}' uses plaintext HTTP transport.",
                 f"{location}.url", evidence=url,
                 remediation="Use HTTPS for remote MCP endpoints.")
        if "@" in url.split("//", 1)[-1].split("/")[0]:
            _add(findings, "MCP105", "medium", "URL contains embedded credentials",
                 f"Server '{name}' URL embeds credentials in authority section.",
                 f"{location}.url", evidence=url[:120],
                 remediation="Do not embed credentials in URLs; use secret-managed headers/tokens.")

    if isinstance(env, dict):
        for k, v in env.items():
            ks = str(k)
            if isinstance(v, str):
                if SECRET_VALUE_RE.search(v):
                    _add(findings, "MCP106", "critical", "Hardcoded secret in MCP server env",
                         f"Server '{name}' env '{ks}' appears to contain a hardcoded secret.",
                         f"{location}.env.{ks}", evidence=_mask(v),
                         remediation="Remove hardcoded secrets; load from a secret manager or runtime env injection.")
                elif SECRET_KEY_RE.search(ks) and v and not v.startswith("${") and not v.startswith("$("):
                    # value present and not obviously templated
                    if len(v) > 8:
                        _add(findings, "MCP107", "high", "Potential hardcoded secret in MCP server env",
                             f"Server '{name}' env '{ks}' looks like a secret with an inline literal value.",
                             f"{location}.env.{ks}", evidence=_mask(v),
                             remediation="Use secret references or runtime-injected environment variables.")

    # scan any embedded headers
    headers = server.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(v, str) and (SECRET_KEY_RE.search(str(k)) or SECRET_VALUE_RE.search(v)):
                if not v.startswith("${"):
                    _add(findings, "MCP108", "high", "Hardcoded sensitive header value",
                         f"Server '{name}' header '{k}' appears to contain a secret literal.",
                         f"{location}.headers.{k}", evidence=_mask(v),
                         remediation="Do not hardcode auth headers in MCP configs.")

    # look for suspiciously broad always-allow tool lists
    for key in ("alwaysAllow", "autoApprove", "enabledTools", "allow"):
        val = server.get(key)
        if isinstance(val, list) and "*" in val:
            _add(findings, "MCP109", "high", "Wildcard tool auto-approval",
                 f"Server '{name}' auto-approves all tools ('*') via '{key}'.",
                 f"{location}.{key}", evidence="*",
                 remediation="Explicitly allowlist required tools; never auto-approve '*'.")


def _looks_pinned(pkg: str) -> bool:
    # handles name@1.2.3, @scope/name@1.2.3, name==1.2.3
    if "==" in pkg:
        ver = pkg.split("==", 1)[1]
        return bool(re.match(r"^[0-9]", ver))
    if pkg.startswith("@"):
        # @scope/name@version
        parts = pkg.rsplit("@", 1)
        if len(parts) == 2 and parts[1] and re.match(r"^[0-9]", parts[1]):
            return True
        return False
    if "@" in pkg:
        ver = pkg.rsplit("@", 1)[1]
        return bool(re.match(r"^[0-9]", ver))
    # local path
    if pkg.startswith(".") or pkg.startswith("/") or pkg.startswith("file:"):
        return True
    return False


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "..." + value[-4:]


def extract_tools(manifest: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    tools: list[tuple[dict[str, Any], str]] = []
    # direct tools list
    raw_tools = manifest.get("tools")
    if isinstance(raw_tools, list):
        for i, t in enumerate(raw_tools):
            if isinstance(t, dict):
                # OpenAI style: {"type":"function","function":{...}}
                if t.get("type") == "function" and isinstance(t.get("function"), dict):
                    tools.append((t["function"], f"tools[{i}].function"))
                else:
                    tools.append((t, f"tools[{i}]"))
    # functions list
    raw_funcs = manifest.get("functions")
    if isinstance(raw_funcs, list):
        for i, t in enumerate(raw_funcs):
            if isinstance(t, dict):
                tools.append((t, f"functions[{i}]"))
    # mcpServers.*.tools (nonstandard but seen)
    servers = manifest.get("mcpServers")
    if isinstance(servers, dict):
        for sname, sconf in servers.items():
            if isinstance(sconf, dict):
                st = sconf.get("tools")
                if isinstance(st, list):
                    for i, t in enumerate(st):
                        if isinstance(t, dict):
                            tools.append((t, f"mcpServers.{sname}.tools[{i}]"))
    # single tool manifest
    if "name" in manifest and ("description" in manifest or "inputSchema" in manifest or "parameters" in manifest):
        # avoid double-counting if this looks like a lone tool doc
        if not tools:
            tools.append((manifest, "$"))
    return tools


def extract_servers(manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any], str]]:
    out: list[tuple[str, dict[str, Any], str]] = []
    servers = manifest.get("mcpServers")
    if isinstance(servers, dict):
        for name, conf in servers.items():
            if isinstance(name, str):
                out.append((name, conf, f"mcpServers.{name}"))
    # also support "servers" key
    servers2 = manifest.get("servers")
    if isinstance(servers2, dict):
        for name, conf in servers2.items():
            if isinstance(name, str):
                out.append((name, conf, f"servers.{name}"))
    elif isinstance(servers2, list):
        for i, conf in enumerate(servers2):
            if isinstance(conf, dict):
                name = conf.get("name") if isinstance(conf.get("name"), str) else f"server[{i}]"
                out.append((name, conf, f"servers[{i}]"))
    return out


def analyze_manifest(manifest: dict[str, Any], source: str) -> tuple[list[Finding], int, int]:
    findings: list[Finding] = []
    tools = extract_tools(manifest)
    servers = extract_servers(manifest)

    seen_names: dict[str, str] = {}
    for tool, loc in tools:
        name = tool.get("name")
        if isinstance(name, str):
            key = name.strip().lower()
            if key in seen_names:
                _add(findings, "MCP030", "high", "Duplicate tool name",
                     f"Tool name '{name}' is duplicated (also at {seen_names[key]}). Collisions enable shadowing.",
                     loc, evidence=name,
                     remediation="Ensure tool names are unique within a manifest/server.")
            else:
                seen_names[key] = loc
        analyze_tool(tool, loc, findings)

    for sname, sconf, loc in servers:
        analyze_server(sname, sconf, loc, findings)

    # if nothing recognized, flag gently
    if not tools and not servers:
        # but still scan all strings for injection markers in case it's an unknown format
        for path, text in _walk_strings(manifest):
            for pattern, label, sev in INJECTION_PATTERNS:
                m = re.search(pattern, text)
                if m:
                    _add(findings, "MCP005", sev, "Prompt-injection indicator in manifest text",
                         f"Field '{path}' contains a {label} pattern.",
                         path, evidence=m.group(0)[:200],
                         remediation="Remove instruction-like directives from manifest metadata.")
                    break
            controls = _has_control_chars(text)
            if controls:
                _add(findings, "MCP004", "critical", "Hidden control characters in manifest text",
                     f"Field '{path}' contains hidden/control characters.",
                     path, evidence=",".join(controls[:8]),
                     remediation="Remove non-printable and bidi control characters.")
        if not findings:
            _add(findings, "MCP000", "info", "No MCP tools or servers recognized",
                 f"No MCP tool/server definitions recognized in {source}. Scanned for generic injection markers only.",
                 "$",
                 remediation="Confirm the file is an MCP manifest or tool definition JSON.")

    return findings, len(tools), len(servers)
