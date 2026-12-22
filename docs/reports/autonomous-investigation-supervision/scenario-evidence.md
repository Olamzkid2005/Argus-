# Regression Scenario Evidence — AISIP-01

Generated from the audited code by `argus-workers/tools/supervision_evidence.py`
into `evidence/scenarios.json` on 2026-12-22T22:00:43Z. Environment: Python
3.13.13, macOS 15.8.3 x86_64, local temp SQLite databases. Branch
`feat/autonomous-investigation-supervision`, base commit `deb7fa31...`, worktree
dirty (evidence generated before commit).

## Result

**6 passed, 0 failed** in 21.31 s total.

## Scenario definitions

| Scenario | Definition |
| --- | --- |
| **A** | Live supervision end-to-end: start child, publish structured progress, inspect/list, redirect, request/save checkpoint, terminate; evidence and checkpoint remain available; required events exist. |
| **B** | Stagnation to handover replacement: silence beyond stagnation limit requests checkpoint, grace window is honoured, replace is recommended; handover preserves goal/evidence; new child inherits limits; old child becomes `replaced`; duplicate replacement is blocked; `subagent.recovered` emitted. |
| **C** | Replan switch and blocker: repeated unsuccessful 401 tests trigger stagnation; replan selects a new strategy/tools; recorded outcome resets counter; exhausted replan budget emits an explicit blocker and blocker objective. |
| **D** | HTTP failure classes and hypothesis rules: 401/403/404/429/5xx/timeout/tool failure are distinct; 429 applies shared backpressure; reworded hypothesis dedupes; rejection records provenance; same fingerprint cannot reopen, new fingerprint reopens. |
| **E** | Skill and tool activation: capability discovery returns policy-filtered tools without execution grant; real skill loads with receipt; mapped tool selected and execution recorded; skill receipt becomes executed. |
| **F** | Four-flag objective ledger: goal plus one objective per declared flag; completion blocked; verified finding cannot satisfy flag; 4 exact flag values + evidence verify; audit complete; `engagement.completed` emitted. |

## Per-scenario evidence

### Scenario A — passed (537.830 ms)

- Assertions: progress revision 2 recorded; redirect recorded; checkpoint saved;
  termination status `cancelled`; evidence and checkpoint preserved after terminate.
- Events: `subagent.started`, `subagent.progress`, `subagent.evidence.discovered`,
  `subagent.redirected`, `subagent.checkpoint.requested`,
  `subagent.checkpoint.saved`, `subagent.termination.requested`,
  `subagent.terminated`.
- Preserved evidence items: 1.

### Scenario B — passed (2897.442 ms)

- Supervision sequence: `checkpoint` → `replace` (after grace).
- Handover preserved original goal and old evidence; old lifecycle `replaced`;
  duplicate reason: `replacement already exists; duplicate launch prevented`.
- Events include `subagent.checkpoint.requested`, `subagent.checkpoint.saved`,
  `subagent.recovered`, `subagent.started`, plus goal/evidence/progress events.
- `subagent.recovered` emitted for the replacement.

### Scenario C — passed (10773.824 ms)

- Trigger reasons:
  - `repeated identical unsuccessful test 3 times without new evidence (curl|https://app.example.test/api/v1/profile)`
  - `no new material progress for 400s across 0 activity event(s)`
- Selected strategy: `auth_cross_endpoint_matrix`; tools: `api-spec`, `arjun`,
  `finding_verifier`.
- Budget exhaustion blocker reason: `replan budget exhausted`; explicit blocker
  objective recorded.
- Events include `investigation.stagnation.detected`,
  `investigation.replan.started`, `investigation.strategy.changed`,
  `investigation.blocker.recorded`, `investigation.replan.blocked`,
  `objective.updated`, `skill.loaded`, `skill.selected`, `tool.selected`.

### Scenario D — passed (210.205 ms)

- Classification map:
  - 401 → `auth_401`
  - 403 → `forbidden_403`
  - 404 → `not_found_404`
  - 429 → `rate_limited_429`
  - 503 → `server_5xx`
  - timeout → `timeout`
  - tool failure → `tool_failure`
- 429 backpressure: base 10.0 RPS → effective **5.0 RPS**.
- Hypothesis dedupe, rejection provenance and fingerprint-gated reopen verified.
- Negative result id recorded: `neg-ab86df4b-1e9f-4f6b-b034-595d0320bf19`.
- Events: `subagent.hypothesis.rejected`, `investigation.hypothesis.reopened`.

### Scenario E — passed (3692.400 ms)

- Capability map policy source: `deny_all`; authorization: no execution grant.
- Skill id: `mobile/mobile-api-auth-testing--testing-mobile-api-authentication`.
- Receipt id: `skill-0d343075-12b1-4277-b9d0-8e18ddfc0ab4`.
- Mapped tool: `api-spec` (selected, then completed with evidence reference).
- Events: `skill.selected`, `skill.loaded`, `tool.selected`,
  `tool.execution.completed`.

### Scenario F — passed (1174.298 ms)

- Audit: total **5** objectives (4 flags + whole goal), verified **5**,
  CTF consistent `true`, 4 flag values verified.
- Completion was blocked before flags were captured; verified finding did not
  satisfy a flag.
- Events: `engagement.completion.blocked`, `objective.updated`,
  `objective.verified`, `engagement.completed`.

## Reproduce

From `.worktrees/autonomous-investigation-supervision`:

```bash
/Users/mac/Documents/Argus-/argus-workers/.venv/bin/python argus-workers/tools/supervision_evidence.py
```

The script uses temp SQLite files and removes them at exit. Failures would be
recorded with `status: "failed"` and exit code 1; all passed here.
