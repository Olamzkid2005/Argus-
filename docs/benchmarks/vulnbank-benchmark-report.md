# VulnBank regression benchmark — conditions, results and blockers

Date: 2026-12-20
Programme branch: `feat/argus-investigation-effectiveness`
Base commit: `7e8815cbb` (baseline)

## Checklist (unchanged)

- Authoritative checklist: `live-testing/vulnbank-gap-checklist.json`
  (programme `ARGUS-REGRESSION`, schema version 1, 52 items, 14 classes).
- The benchmark runner validates it with the existing
  `tools.regression_matrix.load_checklist` and preserves every item id.
- The matrix is computed only by `tools.regression_matrix.run_regression`
  from stored per-item records; chat output is never an input.

## Live target blocker

A live run against `https://www.vulnbank.org` was **not possible in this
environment**:

- `curl https://www.vulnbank.org/` timed out after 8s (no network route to the
  target: HTTP 000). Repeated attempts failed the same way.
- No authorized live VulnBank lab credentials/sessions were available in this
  environment.

No live target result is claimed. The regression run below was therefore
executed against the repository's explicitly authorized local lab fixture
(`argus-workers/test_fixtures/banking-lab`, resettable via `POST /api/reset`)
using the same checklist, the same matrix computation and the same stored-record
proof rules. The fixture implements the VulnBank-style banking operations the
existing flow templates target; it is **not** `www.vulnbank.org` and its
coverage cannot substitute for the live run.

## Conditions

| | Baseline | Candidate |
|---|---|---|
| Code | `7e8815cbb` (worktree `/tmp/argus-bench-base`) | `feat/argus-investigation-effectiveness` |
| Target | `http://127.0.0.1:5011` (local banking-lab fixture) | same |
| Lab reset | `POST /api/reset` before every item | same |
| Operator approval | `benchmark-operator` (lab target + each flow definition) | same |
| Engagement | `ENG-VB-LAB-BASELINE` (isolated data dir) | `ENG-VB-LAB-CANDIDATE` (isolated data dir) |
| Checklist sha256 | identical | identical |
| Feature flags | planner/application-model/flow-generation/governor/time-accounting all absent | all present |

Both runs used the same benchmark harness (`argus-workers/scripts/run_vulnbank_benchmark.py`,
copied unchanged into the baseline worktree for the comparison run).

## Outcome summary

| Outcome | Baseline | Candidate |
|---|---:|---:|
| Verified | 19 | 19 |
| Detected, not verified | 0 | 0 |
| Missed | 0 | 0 |
| Not executed (no executable mapping on this lab) | 32 | 32 |
| Not assessable | 0 | 0 |
| Inconclusive | 0 | 0 |
| Requests made | 104 | 104 |
| Rate-limit incidents | 0 | 0 |
| Wall-clock | 0.87 s | 10.27 s |

Verified items (identical in both runs, because both runs were driven by the
same pre-existing flow templates):

`VB-BOLA-002`, `VB-BOLA-003`, `VB-BOLA-004`, `VB-BOLA-005`, `VB-BOPLA-001`,
`VB-MASS-002`, `VB-MASS-003`, `VB-TXN-001` … `VB-TXN-008`, `VB-RACE-001` …
`VB-RACE-003`, `VB-RESET-002`.

By class: Transaction logic 8/8 mapped, BOLA 4/6 mapped, Race conditions 3/3,
Mass assignment 2/3, BOPLA 1/4, Weak password reset 1/3.

## What the comparison shows and does not show

- **Does not show** a coverage gain on the local lab: the flow DSL and the 22
  banking templates already existed at the base commit, and both runs used the
  benchmark harness to drive those templates. This is the honest result.
- **Shows** that the 19 verified items remain verified through the unchanged
  matrix proof rules after the programme's changes (no regression), and that
  the 32 unmapped items stay visibly `not_executed` with an explicit reason
  instead of being reported as clean.
- The candidate wall-clock increase (0.87 s → 10.27 s for the same 104
  requests) is the shared target governor applying the 10 rps per-host rate
  limit and response classification to flow traffic. It is a deliberate cost
  of coordinated rate control, not a functional regression.
- The improvement this programme adds is not template execution but the
  *selection* path: the candidate's normal planner observes the application,
  builds an evidence-backed model, generates a flow, validates it, and executes
  it only with recorded approval — demonstrated separately in
  `docs/benchmarks/gate-a/gate-a-summary.json` (flow
  `gen-transfer-amount-717e7d4988` → verified finding
  `336b1201-4ad9-4785-8553-eaa7e6f4546c`), which the baseline cannot do
  (planner integration, application model and flow generation are absent).

## Remaining misses / not-executed reasons

- 32 of 52 checklist items have no executable flow or tool mapping in this
  environment (no fixture endpoint for payments, GraphQL, AI surface, uploads,
  source-level checks, CSRF, session expiry, GraphQL authorization, rate
  limiting, path traversal, etc.). They are recorded `not_executed` with that
  reason — not as passed.
- Source-level items (`VB-SRC-*`) require an authorized repository checkout of
  the target; none is available for `www.vulnbank.org` here.
- Rate-limiting items (`VB-RATE-*`) were not run in this benchmark pass; the
  governor's 429 handling is demonstrated by integration tests and Gate C.

## Artifacts

- `docs/benchmarks/vulnbank-benchmark-baseline-lab.json` / `.md`
- `docs/benchmarks/vulnbank-benchmark-candidate-lab.json` / `.md`
- `docs/benchmarks/gate-a/gate-a-summary.json` / `.md`
- `docs/benchmarks/vulnbank-investigation-reconstruction.json` / `.md`
