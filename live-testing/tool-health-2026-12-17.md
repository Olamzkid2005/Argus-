# Tool health check — VulnBank gap programme

- Generated: 2026-12-17T13:11:31.214084+00:00
- Scope: tools for Stages 1–5 and the browser verifiers.
- Command: `python3 argus-workers/tools/tool_health_check.py`

Levels: 0 not registered, 1 definition registered, 2 dependencies installed,
3 invocation succeeded, 4 finding or clean result produced, 5 evidence persisted.
A registered definition is not availability. Exit code 0 is not evidence.
Levels 3–5 require an execution record; no network calls are made by this check.

## Summary

- Level 0 (Not registered): 1
- Level 1 (Definition registered): 7
- Level 2 (Dependencies installed): 6
- Level 3 (Invocation succeeded): 0
- Level 4 (Result produced): 0
- Level 5 (Evidence persisted): 0

## Results

| Tool | Level | Level name | Missing prerequisite or failure | Notes |
| --- | --- | --- | --- | --- |
| `ai-surface` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `bucket_upload` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `phpcs` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `dual_auth_scanner` | 0 | Not registered | definition registered (not in tool_definitions.TOOLS (is_tool_available=False)) | not in tool_definitions.TOOLS (is_tool_available=False) |
| `playwright-bola` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `graphql` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `ai_vuln_scanner` | 2 | Dependencies installed | invocation not attempted (no authorized target or execution record supplied) |  |
| `browser-verifier:bola` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:xss` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:ssrf` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:lfi` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:jwt` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:secrets` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
| `browser-verifier:privilege-escalation` | 1 | Definition registered | dependencies installed (playwright package not installed (checked Argus-Tui/node_modules and node_modules)) |  |
