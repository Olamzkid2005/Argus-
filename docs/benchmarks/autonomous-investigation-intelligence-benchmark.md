# Autonomous Investigation Intelligence — Controlled Lab Benchmark

**Date:** 2026-12-22
**Raw JSON:** `docs/benchmarks/autonomous-investigation-intelligence-benchmark.json`
**Command:** `python argus-workers/scripts/benchmark_investigation_intelligence.py`
**Module:** `argus-workers/investigation_intelligence/benchmark.py`
**Tests:** `argus-workers/tests/test_investigation_benchmark.py` (2 passed)

## 1. Purpose and honest scope

This benchmark compares two planning behaviors on the same deterministic multi-path lab topology and the same synthetic world rules:

1. **Baseline:** a deterministic simulation of legacy flat planning behavior: sequential single-agent probing of every edge on every candidate path, no deduplication, no dependency/feasibility gating, no prioritization, no contradiction invalidation and no verification authority.
2. **New:** the implemented autonomous investigation intelligence path (typed relationships, feasibility, prioritization, path→objective bridge, DAG scheduler, commander, runtime bridge with policy/scope/fencing/verification gates and adaptive executor).

**Important limit:** the baseline is a simulated legacy policy in the controlled lab, not the pre-change production Argus runtime. These numbers describe the controlled lab only and are not production performance claims.

## 2. Lab configuration

- Topology: external entry → App A / App B; Identity A / Identity B; Database A; Protected Resource B with `SECURITY_BOUNDARY` and `CONTROLS` edge.
- Five candidate paths: viable route A (prerequisite chain of 2 objectives), viable route B (1 objective), misleading inferred edge path (1 objective, later contradicted), contradicted connectivity path (1 objective, later contradicted), inaccessible boundary-denied path (`BLOCKED`, no objective).
- Agents: `agent-a` and `agent-b`, max 1 claim per agent per round.
- New configuration tool call delay: 0.01 s; two concurrent agents; commander selects all objectives from current state/evidence without operator-specified targets.
- Baseline budget: 16 sequential probes (all candidate path edges).
- Timing model: **logical tool-seconds**, one logical second per tool call. New parallel waves of up to two claims last one logical second per wave; baseline sequential probes last one logical second each. Actual wall time for the recorded new run was ~1.60 s (`new_actual_wall_seconds` in JSON) and is not used for comparisons.

## 3. Results (recorded run)

| Metric | Baseline (legacy sim) | New (investigation intelligence) |
|---|---:|---:|
| Probes / tool calls | 16 | 6 |
| Duplicate investigation rate | 0.375 (6/16) | 0.0 (0 duplicates; 1 declared recovery retry) |
| Blocked-route probes | 4 | 0 |
| Failed executions / probes | 4 | 3 (2 contradicted-path negatives + 1 transient failure) |
| Transient failure recovery rate | 0.0 | 1.0 (1/1 viable failed objective recovered and completed) |
| Independently verified findings / completed objectives | 0 | 3 |
| Verified paths | 0 | 2 |
| Time to first meaningful discovery (logical s) | 11.0 | 1.0 |
| Time to first verified finding (logical s) | not produced | 2.0 |
| Elapsed (logical s) | 16.0 | 3.0 (3 active waves) |
| Legacy tool successes per hour / verified objectives per hour | 2700.0 (tool successes, unverified) | 3600.0 (independently verified objectives) |
| Unresolved or false candidate paths / rate | 5 / 1.0 | 0 / 0.0 |
| Effective concurrency | 1 | 2 |
| Policy gate calls | 0 (no gate) | 41 |
| Decisions recorded | 0 | 18 |

Metric notes:

- **Duplicate investigation rate (baseline):** probes on an edge already probed (6 repeated probes of shared/known edges across candidate paths). **New:** querying the same canonical missing-fact key without a failure/retry cause; the one retry is B-access recovery after its controlled transient failure and is reported separately as `recovery_retries`.
- **Time to first meaningful discovery:** first wave/step yielding new evidence/knowledge. New wave 1 produced negative contradiction observations; baseline first new fact was probing inferred RUNS_AS at step 11.
- **Time to first verified finding:** first completion backed by authoritative verification. New wave 2 produced the first completed verified objective; legacy simulation has no verification authority, so none is produced.
- **False/unresolved path rate:** baseline never invalidates misleading/contradicted/blocked paths (5/5 unresolved or wrongly viable); new resolves all 5 paths (2 verified, 2 contradicted, 1 blocked).
- **Throughput:** baseline's 2700/h counts unverified tool successes including trivial re-observation; new's 3600/h counts independently verified completed objectives. They are not equivalent quality units; both are shown to avoid hiding the baseline's raw activity.

## 4. Interpretation

In this controlled lab:

- The new path avoided duplicate probes and never probed the boundary-denied route.
- It established and independently verified three missing facts and two attack paths from six tool calls.
- It recovered the controlled transient failure with a second attempt while keeping the failed attempt in history.
- It invalidated the misleading and contradicted routes with evidence refs and superseded their objectives, reducing unresolved/false candidate paths to zero.
- It used two agents concurrently (3 active waves vs 16 sequential baseline steps) under logical timing.

These results support the planning/feasibility/verification behavior in the lab. They do not measure real-world scan time, production tool reliability, or LLM-planning quality.

## 5. Reproducibility

- `pytest argus-workers/tests/test_investigation_benchmark.py -q -p no:randomly` asserts baseline and new metrics and determinism across two runs (excluding measured wall time).
- `python argus-workers/scripts/benchmark_investigation_intelligence.py [output.json]` regenerates the JSON report.
- Lab determinism is covered by `test_multi_path_lab_is_deterministic`:
  candidate paths, objective statuses, completed/superseded counts, rounds, tool calls, verified paths, attempt outcomes, dependency ordering and concurrency rounds match across runs.
