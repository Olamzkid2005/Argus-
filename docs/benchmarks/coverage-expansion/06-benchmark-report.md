# 06 — Benchmark report: Mode A, Mode B and baseline comparison

## Question

Can Argus execute and independently verify all 51 immutable VulnBank checklist items on the local loopback lab in (A) a deterministic direct registry run and (B) the normal outer autonomous `argus assess` planner path, while preserving the 19 baseline regression cases and comparing fairly with the baseline?

**Review refresh:** The initial delivery artifacts showed that text redaction had corrupted JSON syntax in 9 strategy evidence files. The defect was fixed with structured `redact_json_payload`, flow evidence now carries state snapshots and caps, benchmark items carry `required_evidence`, and both modes were rerun. All numbers below are from the post-fix runs.

## Baseline (unchanged, read-only)

- Artifact: `docs/benchmarks/vulnbank-benchmark-baseline-lab.json` (ENG-VB-LAB-BASELINE, generated 2026-12-20T17:34:51.342095+00:00)
- Result: **19 / 51 verified**, 32 not executed, 0 missed/inconclusive/detected-unverified
- Requests: 104; wall-clock: 0.866 s
- Definition: only the existing 19 flow-template items were executable; no resets, no rate-limit traffic, no source scan, no verifier strategies. The baseline file and checklist were not modified.

## Mode A — deterministic 51-item registry run

- Command: `python3 scripts/run_vulnbank_benchmark.py --mode deterministic --target http://127.0.0.1:5011 --engagement-id ENG-VB-COV-MODE-A --operator benchmark-operator --data-dir .tmp/bench-a-data --out docs/benchmarks/coverage-expansion/mode-a-deterministic.json --markdown docs/benchmarks/coverage-expansion/mode-a-deterministic.md`
- Execution: every checklist item in order through `InvestigationExecutor`, with `POST /api/reset` before every item through the scope guard and shared governor; all 51 resets succeeded (0 failures).
- Result: **51 / 51 verified**; selected 51; executed 51; negative controls passed 51; matrix counts {'detected_unverified': 0, 'inconclusive': 0, 'missed': 0, 'not_assessable': 0, 'not_executed': 0, 'verified': 51}.
- Requests: **450** (399 investigation + 51 lab resets); wall-clock **94.195 s**.
- Baseline comparison: verified delta **+32** (19 → 51); regressed items: none; requests ratio 4.327x; wall-clock ratio 108.77x.

## Mode B — normal outer autonomous assessment

- Command (runner launches outer CLI as a subprocess): `python3 scripts/run_vulnbank_benchmark.py --mode autonomous --target http://127.0.0.1:5011 --engagement-id ENG-VB-COV-MODE-B --operator benchmark-operator --data-dir .tmp/bench-b-data --out docs/benchmarks/coverage-expansion/mode-b-autonomous.json --markdown docs/benchmarks/coverage-expansion/mode-b-autonomous.md --max-strategies 64 --request-budget 1200 --assess-timeout 900`
- Outer command: `python3 -m cli.main assess http://127.0.0.1:5011 --local ... --coverage-max-strategies 64 --coverage-request-budget 1200 --coverage-reset-lab --operator benchmark-operator --identities-json test_fixtures/banking-lab/identities.json --source-repo test_fixtures/source-lab/repo --source-allowed-root test_fixtures/source-lab`
- Result: **51 / 51 verified**; planner selected 51 and skipped 0 (all 51 observed/authorized within budget); history file present with 51 entries, statuses {'verified': 51}; negative controls passed 51.
- OpenAPI discovery: status `observed` at `/openapi.json`; declared 39 paths; full model observed 43 paths / 50 operations (recon/object-map enrichment adds paths); selection reason recorded in `coverage-plan.json`.
- Requests: **450** (399 investigation + 51 lab resets); wall-clock **380.291 s** including full recon/scan, 51 resets, source scan and analyze phase.
- Outer assess exit code: **2** (`DEGRADED`, existing local analyze snapshot message `DATABASE_URL is not set — cannot create snapshot for analysis`); assess timed out: False; coverage planner, findings, evidence, history and timeline artifacts persisted successfully (see `mode-b-autonomous.assess.log` and E2E test).
- Engagement `6968e795-499f-4984-9cae-4fffb233d9f7`; SQLite finding ids all persisted; 60 unique finding ids across 51 items; `<data_dir>/artifacts/engagements/6968e795-499f-4984-9cae-4fffb233d9f7/blitz/scanning/execution-timeline.json` records strategy/evidence events.
- Baseline comparison: verified delta **+32** (19 → 51); regressed items: none; requests ratio 4.327x; wall-clock ratio 439.135x.

## Fair comparison and metric interpretation

| Dimension | Baseline | Mode A | Mode B |
|---|---|---|---|
| Verified items | 19 / 51 | 51 / 51 | 51 / 51 |
| Selected items | 19 flows | 51 | 51 (planner) |
| Investigation requests | 104 | 399 | 399 |
| Lab reset requests | 0 | 51 | 51 |
| Total requests | 104 | 450 | 450 |
| Wall-clock seconds | 0.866 | 94.195 | 380.291 |
| Negative controls passed | not tracked separately | 51 | 51 |

- Both modes use the same target, operator, synthetic identities, source fixture, 51-strategy / 1200-request ceiling, evidence stores and matrix validation. Both reset the lab before each strategy through the governed session (51/51 resets, 0 failures).
- The investigation request total is identical (399); the extra 51 requests are the authorized lab resets. Baseline used only 19 flow templates and no resets/source/rate-limit work. The 4.327x request ratio is the measured cost of covering 32 new items plus resets, rate-limit tests and source proofs — not a claim of efficiency improvement.
- Mode B wall-clock includes the full outer `argus assess` reconnaissance/scanning path (about 4 minutes before the coverage planner) and the local analyze phase failure; Mode A drives the registry directly, so its wall-clock is not a speedup claim. Source static scan takes ~16 s on first call; rate-limit strategies create shared 1 req/s target backpressure after 429s. Both modes finish with 51/51 verified and no baseline regression.
- **Observed stateful limitation:** an earlier Mode B run without `--coverage-reset-lab` missed VB-MASS-003 because prior flow execution had changed the fixture card allocation state (`next_card_id` toggles between 1 and 2). The final Mode B path uses the explicit lab reset option, is deterministic, and is reported here; the limitation is documented in `09-limitations-and-unverified.md`.

## Artifacts

- Mode A: `mode-a-deterministic.json`, `mode-a-deterministic.md`, evidence under `.tmp/bench-a-data/`
- Mode B: `mode-b-autonomous.json`, `mode-b-autonomous.md`, `mode-b-autonomous.assess.log`, `mode-b-autonomous.assess-output.json`, evidence/timeline under `.tmp/bench-b-data/`
- Baseline comparison JSON: `baseline-comparison.json`
