# Performance Evidence — AISIP-01

Source: `evidence/performance.json`, regenerated from the audited code by
`argus-workers/tools/supervision_evidence.py` on 2026-12-22T22:02:00Z.
Environment: Python 3.13.13, macOS 15.8.3 x86_64, 8 CPUs, local temp SQLite.
Total measurement time: 77.65 s. This is a local single-process benchmark, not a
production load test.

No performance acceptance threshold was supplied in the task brief, so this
report records measurements and risks only. It does not claim a speedup. An
earlier run of the same script on the same machine showed lower replan/brief
times (replan median 9.2 s vs 18.4 s), so variance is high.

## Results (milliseconds unless noted)

| Operation | n | min | median | mean | p95 | max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `start_subagent` | 20 | 7.249 | 8.851 | 14.507 | 59.190 | 67.398 |
| `publish_progress` | 10 | 8.282 | 10.753 | 10.571 | 12.844 | 12.844 |
| `list_subagents` (active) | 20 | 6.636 | 8.581 | 10.156 | 14.511 | 20.607 |
| `inspect_subagent_state` | 20 | 15.053 | 21.235 | 23.484 | 45.930 | 48.289 |
| `request_checkpoint` | 10 | 45.700 | 50.096 | 58.147 | 133.597 | 133.597 |
| `terminate_subagent` | 1 | 9.737 | 9.737 | 9.737 | 9.737 | 9.737 |
| `create_objective` | 20 | 7.598 | 8.982 | 9.686 | 13.466 | 14.668 |
| `objective_audit` | 10 | 7.584 | 11.223 | 12.613 | 23.117 | 23.117 |
| `ctf_seed_four_flags` | 5 | 63.441 | 84.057 | 91.328 | 138.320 | 138.320 |
| `capability_discovery` | 5 | 934.739 | 1022.200 | 1103.107 | 1459.102 | 1459.102 |
| `skill_activation_with_real_load` | 5 | 668.097 | 1383.658 | 1283.747 | 1609.019 | 1609.019 |
| `replan_investigation` | 2 | 11175.051 | 18391.478 | 18391.478 | 25607.906 | 25607.906 |
| `build_brief_with_supervision` | 2 | 5277.148 | 6333.811 | 6333.811 | 7390.474 | 7390.474 |
| Python CLI `state` roundtrip | 5 | 570.272 | 736.545 | 741.719 | 908.204 | 908.204 |

Response classification: 1000 calls in **60.185 ms** total, **60.185 µs/call**.

`build_brief` reported `available = true` and `supervision.available = true` in
both measured calls.

## Observations

- Hot local store operations (start, progress, list, inspect, objective create,
  audit) are about 8–21 ms median. Checkpoint save is about 50 ms median.
- Control CLI calls cost about 0.57–0.91 s because each call spawns a Python
  process.
- Expensive operations touch the real skill library, SPEC recall, replan
  planning and brief generation: about 1–1.6 s for capability discovery/activation,
  about 5–7 s for the brief, and 11–26 s for replan in this run.
- `replan_investigation` has the highest latency and the highest variance
  (median 18.4 s, max 25.6 s, only 2 samples; earlier run 9.2 s median). It is a
  risk for hot-loop use or short evaluation intervals until profiled/cached.
- Sample counts are small for replan and brief. Do not use these values as
  service-level guarantees.

## Risks / follow-up

1. Profile and cache `replan_investigation` and `build_brief` before enabling
   them on a shorter evaluation cadence than 60 s.
2. Cache skill/registry/SPEC resolution if heartbeat frequency increases.
3. Add a server/PostgreSQL benchmark and a live monitor stress test before
   production acceptance.
