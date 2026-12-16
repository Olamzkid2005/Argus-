# Issue: assessment-orchestrator tool findings are not persisted (and recon/scan execute 0 tools)

- Date: 2026-12-16
- Repo: `/Users/mac/Documents/Argus-` (Argus 5.0.0, macOS, zsh)
- Target: `https://www.vulnbank.org`
- Engagement: `e62cbb6c-c9c6-4f03-a67d-809032a29c05` (created in `~/.argus/assessments/assessments.db`, org_id `local`, status `created`)
- Interface used: direct tool call, **not** the TUI/CLI:
  - `python3 argus-workers/tools/run_agent_tool.py assessment_orchestrator --target https://www.vulnbank.org --extra '{"tech_stack":["web"]}' --engagement-id e62cbb6c-c9c6-4f03-a67d-809032a29c05`
  - Also invoked through the MCP `assessment-orchestrator` tool (same command).

## TL;DR (what is still broken)

1. The orchestrator returns only **lifecycle** findings; **no actual tool findings** make it into the result.
2. Nothing is persisted to the engagement store: the engagement row exists in `~/.argus/assessments/assessments.db` but `findings` has 0 rows for it, no `agent_finding_emission_claims`, and no evidence files under `~/.argus/evidence/<engagement>/`.
3. For phase `recon` and `scan`, `tools_executed` is **0** (so no tool could have produced a finding). `deep_scan` executed 1 tool, `repo_scan` 11 (all path-target mismatch errors). `analyze`/`report` 0.

## Reproducer and observed output

Command (exit 0):

```
cd /Users/mac/Documents/Argus-
python3 argus-workers/tools/run_agent_tool.py assessment_orchestrator \
  --target https://www.vulnbank.org \
  --extra '{"tech_stack":["web"]}' \
  --engagement-id e62cbb6c-c9c6-4f03-a67d-809032a29c05 \
  > /tmp/orch_out.json 2>/tmp/orch_err.log
```

`/tmp/orch_out.json` (snapshot):
- `success: true`, `findings_count: 14`, `error: ""`
- All 14 findings are `INFO` and `source_tool: assessment_orchestrator`:
  - `ORCHESTRATION_PLAN` (1)
  - `PHASE_STARTED` ×6 + `PHASE_COMPLETE` ×6
  - `ORCHESTRATION_COMPLETE` (1)
- No `httpx` / `whatweb` / `subfinder` / `nmap` / `nuclei` findings appear.

`PHASE_COMPLETE` evidence from `/tmp/orch_out.json`:

```
{"phase":"recon","tools_executed":0,"findings":2}
{"phase":"scan","tools_executed":0,"findings":4}
{"phase":"deep_scan","tools_executed":1,"findings":6}
{"phase":"repo_scan","tools_executed":11,"findings":8}
{"phase":"analyze","tools_executed":0,"findings":10}
{"phase":"report","tools_executed":0,"findings":12}
ORCHESTRATION_COMPLETE: {"total_phases":6,"results_by_phase":{"recon":0,"scan":0,"deep_scan":1,"repo_scan":11,"analyze":0,"report":0}}
```

`/tmp/orch_err.log` contains only LLM 403 fallbacks + ScopeValidator "NO SCOPE CONFIGURED" + the repo_scan "Target kind mismatch" messages. No "Tool X failed in phase" lines.

Store check (`~/.argus/assessments/assessments.db`):

```
select id,status,target,created_at from engagements where id like 'e62cbb6c%';
-> e62cbb6c-c9c6-4f03-a67d-809032a29c05 | created | https://www.vulnbank.org | 2026-12-16T12:47:42.797322+00:00

select count(*) from findings where engagement_id='e62cbb6c-...';            -> 0
select count(*) from agent_finding_emission_claims where engagement_id='...'; -> 0
select count(*) from agent_observation_index where engagement_id='...';      -> 0
```

`~/.argus/run-engagement.json` has `{"target":"https://www.vulnbank.org","engagementId":"e62cbb6c-..."}`.

## What DOES work (verified separately)

- Live target reachable after DNS fix (below); `curl https://www.vulnbank.org` → 200; `/static/openapi.json` → 200.
- Direct `mcp.call_tool("httpx", arguments={"target": ...})` returns `meta.data.structured` with 2 findings; `whatweb` returns a tech finding.
- Feeding those structured findings through `FindingBuilder.add(...)` works after the fixes below (produces `SCAN_RESULT` INFO findings, no exception).
- Direct `mcp.handle_agent_init({... "pipeline":[...] ...})` with the same params returns a non-empty `plan`:
  - recon → `['subfinder','httpx','whatweb','nmap','gospider']`
  - deep_scan → `['nuclei','sqlmap','testssl','commix']`
- In the in-process orchestrator path, the deterministic fallback message appears ("LLM tool selection returned None ... falling back to deterministic plan for recon") yet `tools_executed` is 0 for recon/scan. So `session_result.get("plan", [])` inside the orchestrator must be coming back empty (or the loop skips), even though a direct call now returns a non-empty plan. **Unresolved** — likely continuity/checkpoint state from earlier runs on the same engagement id, or `authorized_scope=""` / context-shape difference.

## Suspected root causes

### 1) Native tools never attach findings to the engagement (persistence gap)

- `argus-workers/tools/run_engagement.py::attach_run(engagement_id, tool, target, findings)` is the single writer: it writes `<data_dir>/evidence/<engagement>/<tool>-<stamp>.json` and upserts findings via `SQLiteFindingRepo.batch_create_or_update_findings`.
- **Only** `argus-workers/tools/scripts/delegate_shim.py::attach_to_engagement` calls `attach_run` (delegate-shim tools: ai-vuln-scanner, sqlmap, etc.).
- `argus-workers/tools/run_agent_tool.py` (lines ~277–329) handles **native Tool classes** like `assessment_orchestrator`: it calls `tool_instance.execute(ctx)`, builds the JSON output, prints it and exits — it **never calls `attach_run`** even when `--engagement-id` is present and `result.findings` is non-empty.
- Result: findings from the orchestrator (and other native Tool classes) go back to the caller only; nothing is written to the SQLite store and no evidence file exists.
- Fix candidate: in `run_agent_tool.py`, after computing `result`, if `args.engagement_id` and `result.findings`, call `run_engagement.attach_run(...)`. **Watch out for double-attach**: delegate tool classes spawn `delegate_shim.py`, which already calls `attach_run` itself. Need an idempotency / "was already attached" check (or only attach for non-delegate tools). Upsert is keyed on `(engagement_id, endpoint, type, source_tool)` so rows may dedupe, but an extra evidence file would be written per attach.

### 2) Orchestrator recon/scan get an empty `tool_order` (so 0 tool findings)

- `argus-workers/tools/assessment_orchestrator.py` lines 92–94:
  ```python
  session_result = mcp.handle_agent_init(init_params)
  session_id = session_result.get("session_id", "")
  tool_order = session_result.get("plan", [])
  ```
  then `for tool_name in tool_order:` (line 150). `PHASE_COMPLETE` shows `tools_executed: 0` for recon and scan.
- `init_params["context"]["authorized_scope"]` is `ctx.authorized_scope` which `run_agent_tool.py` sets to `""` (empty string), while our direct test used `None`. Also `run_agent_tool.py` takes scope from engagement context, not `extra`.
- Possible factors: continuity/hypothesis/observation state for the reused `engagement_id` (it was used by two earlier failed orchestrator runs), or the LLM-fallback path returning an empty plan. Need to log `session_result` inside the orchestrator and test a fresh engagement id.

### 3) MCP tool wrapper reports "completed with issues: Command failed" even when run_agent_tool exits 0

- The MCP `assessment-orchestrator` result earlier said `completed with issues: Command failed: python3 argus-workers/tools/run_agent_tool.py ...` and printed stderr logs, even though the direct invocation now exits 0 with `success: true`. Possibly the wrapper treats any stderr output (LLM 403 logs) as failure, or an earlier non-zero exit before the last fixes. Worth checking the MCP wrapper's success/exit parsing. (Execution-level detail; not the core persistence bug.)

## Bugs already fixed in this session (baseline for the other agent)

Uncommitted working-tree changes (`git diff`):

1. **`argus-workers/tool_core/finding_builder.py`** — `add()` did `severity.upper()` but the reactive parser pipeline emits numeric severities 0–4 (`INFO..CRITICAL`), crashing the orchestrator with `'int' object has no attribute 'upper'`. Added `_severity_label()` (handles int / integral float / numeric string / name) and used it in `add()` and the `findings` setter. Regression tests added to `tests/test_tool_core_finding_builder.py`.
2. **`argus-workers/utils/sanitization.py`** — `sanitize_evidence()` assumed a dict and crashed with `'list' object has no attribute 'items'` because parser structured findings carry `evidence` as a **list of dicts**. Now accepts dict/list/scalar recursively and preserves shape (None still `{}`). Tests added to `tests/test_utils_sanitization.py`.
3. **`argus-workers/config/llm_env.py`** — `OWN_LLM_ENV_VARS` only had `LLM_API_KEY`; `.env` sets `REFUSELESS_API_KEY` (and `runtime/preflight.py` counts it) so the worker resolved `None` → no Authorization header → 403 from `api.refuseless.com`. Added `REFUSELESS_API_KEY` as second own key. Tests in `tests/test_llm_env.py` (also repaired 3 test lines whose env values were literally `__REDACTED__`).
4. **Environment (not code)** — system DNS resolver `4.2.2.2` returned Cloudflare IPs `188.114.96.3/.97.3` that refuse connections; `1.1.1.1`/`8.8.8.8` return working `104.21.5.243` / `172.67.134.11`. `networksetup -setdnsservers Wi-Fi 1.1.1.1` was run; curl now 200.

Test run status after fixes: `tests/test_utils_sanitization.py tests/test_sanitization.py tests/test_security.py tests/test_tool_core_finding_builder.py tests/test_llm_env.py` → **96 passed**.

## Files to inspect

- `argus-workers/tools/assessment_orchestrator.py` (loop lines ~149–232, result ~276–294)
- `argus-workers/tools/run_agent_tool.py` (lines ~277–329: output/exit, no attach)
- `argus-workers/tools/run_engagement.py` (`attach_run`, `ensure_engagement`, `default_db_path`)
- `argus-workers/tools/scripts/delegate_shim.py` (`attach_to_engagement`, ~line 786)
- `argus-workers/mcp_server.py` (`call_tool` ~1431, `handle_agent_init`)
- `argus-workers/database/sqlite_backend.py` (`SQLiteFindingRepo.batch_create_or_update_findings`)
- `argus-workers/tests/test_run_engagement.py` (expected persistence chain)
- `argus-workers/tests/test_phase11_observation_reporting.py` (emission claims)
- TS side: `Argus-Tui/packages/opencode/src/argus/engagement/run-context.ts` (creates run engagement); `argus-tools.ts` passes `--engagement-id`.

## Evidence artifacts

- `/tmp/orch_out.json` — orchestrator JSON result (success true, 14 lifecycle findings)
- `/tmp/orch_err.log` — orchestrator stderr (LLM 403 fallbacks, scope validator, target-kind mismatches)
- `~/.argus/assessments/assessments.db` — engagement row only; `findings` 0 for this engagement
- `reports/vulnbank-privesc-chain-plan.md` — offline attack-chain plan built from earlier recon (unrelated)

## Suggested debugging steps

1. Add a log/inspect of `session_result` in `assessment_orchestrator.execute` right after `handle_agent_init`, and run with a **fresh** engagement id + clean state; confirm `plan` is non-empty and `tools_executed` > 0 for recon/scan.
2. Check why `deep_scan` executed 1 tool and whether the tools' `structured` output reached `builder.add` (add logging of `len(structured)` per tool).
3. Fix persistence: decide whether `run_agent_tool.py` should call `attach_run` for native Tool classes (skip when already attached by delegate shim), then verify rows appear in `~/.argus/assessments/assessments.db` findings and an evidence JSON exists under `~/.argus/evidence/<engagement>/`.
4. Confirm the MCP wrapper does not flip `success` to failure on stderr output (LLM 403 logs).
