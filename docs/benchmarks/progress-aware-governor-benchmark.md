# Progress-Aware Governor Benchmark

This benchmark is repeatable and local. It uses an authorized loopback HTTP
fixture, deterministic scripted LLM decisions, controlled clocks, and the real
PhaseSupervisor / BlitzAgentRunner / ExecutionEngine / ReproductionEngine /
FindingPersistenceService code paths. It does **not** use Docker and does not
contact any external or live target.

## Expected-finding manifest

The expected results are recorded in
[`progress-aware-governor-manifest.json`](progress-aware-governor-manifest.json).
The manifest declares:

- Two expected vulnerable findings (JWT asymmetric-to-HMAC key confusion and SQL
  injection). Each must be detected as a candidate, verified as `reproduced` by
  real local HTTP verification, promoted with contract provenance, and persisted
  as `CONFIRMED`.
- One expected negative control (JWT key-confusion endpoint with a secure
  policy). It must verify as `not_reproduced` and must not become `CONFIRMED`.
- An unexecuted objective must stay `untested` and must never be reported clean.
- A candidate without reproduced verification must stay `suspected` and must not
  count as a verified discovery.

## Commands

From `argus-workers`:

```bash
python3 -m pytest tests/test_progress_governor_benchmark.py -q
python3 -m pytest tests/test_progress_governor_acceptance.py -q
python3 scripts/generate_progress_governor_example.py
```

The last command regenerates the example artifacts in
`docs/reports/progress-aware-governor-example/`.

## Verification and persistence results

The benchmark test measures the local fixture through real HTTP:

| Manifest item | Expected | Measured |
|---|---|---|
| `expected-jwt-key-confusion` | `reproduced`, confirmed | `reproduced`, `CONFIRMED` |
| `expected-sqli` | `reproduced`, confirmed | `reproduced`, `CONFIRMED` |
| `control-secure-jwt-key-confusion` | `not_reproduced`, not confirmed | `not_reproduced`, `SUSPECTED` (not confirmed) |
| `untested-checker` objective | `untested`, no evidence | `untested`, no evidence |

The detection phase produced 2 candidate findings with status `suspected` and
`confirmed = 0`. After verification, 2 findings were persisted with
`verification_status` / `status = CONFIRMED` and full contract provenance; the
secure control stayed unconfirmed. Objective completion never substituted for
verification, and raw finding count is not used as the primary quality metric.

## Before/after controlled comparison

Both runs use the same deterministic fixture, scripted LLM, controlled clock,
and local scope/policy boundary. **Before** disables stagnation intervention,
replanning and the per-agent wall-clock stop (matching the pre-governor
behaviour); **after** uses the progress-aware governor with configurable limits
(4-agent wave, 2 waves, 5 tools per agent, 300s review, 600s intervention,
900s agent wall clock).

Measured by `test_before_and_after_controlled_fixture_repeated_execution_and_replan`:

| Metric | Before | After |
|---|---:|---:|
| Agents created | 4 | 5 (4 initial + 1 replacement) |
| Dispatched tool calls | 7 | 6 |
| Stalled agent tool executions | 5 | 3 |
| Repeated identical stalled-agent calls | 4 | 2 |
| Tool execution records (including blocked) | 8 | 7 |
| Failed tool events (out-of-scope block) | 1 | 1 |
| Replans generated / recovered | 0 / 0 | 1 / 1 |
| Objective completion rate | 0.25 (1/4) | 0.40 (2/5) |
| Investigation coverage | 1.0 | 1.0 |
| Eligible vs executed tool utilization | 0.667 | 1.0 |
| Agent productivity | 0.5 | 0.6 |
| Stagnation frequency | 0.0 | 0.2 |
| Evidence completeness | 1.0 | 1.0 |
| Controlled-clock duration | 1330s | 1105s |
| Time to first discovery | 270s | 270s |
| Verified discoveries per minute | unavailable (no verification in this fixture) | unavailable |

The repeating agent was stopped at a safe boundary before a fourth probe
dispatch, its accepted finding and evidence reference were preserved, and the
materially different replacement completed. No tool ran after the stall on the
old agent, and the out-of-scope call was blocked before dispatch in both runs.

## Honest limits

- This is a deterministic fixture, not a live-world assessment. It does not
  prove 90-minute live performance, LLM planning quality, or finding quality
  against a real target.
- The before/after baseline is a controlled configuration of the same fixture
  with the governor disabled, not a historical commit measurement.
- Verification metrics in the benchmark test use real local HTTP verification
  outcomes appended as `verification_recorded` events; the acceptance fixture
  contains no verification step, so its verified rate stays unavailable rather
  than zero.
- Token and cost metrics stay unavailable unless provider usage data exists.
