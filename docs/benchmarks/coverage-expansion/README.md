# VulnBank 51-item coverage expansion — deliverables

This directory contains the 10 numbered deliverables (00–09) plus machine artifacts for the isolated branch `feat/vulnbank-51-item-coverage` (base `a5edd104fc87c0c0f67d814c51b4f2d566694eda`). All work was executed against the local loopback lab `http://127.0.0.1:5011`; the checklist and baseline were not modified and `master` was not touched.

| Deliverable | File |
|---|---|
| 00 Final delivery report | `00-final-delivery-report.md` |
| 01 Initial coverage audit (all 51 ids) | `01-initial-coverage-audit.md` |
| 02 Implementation report | `02-implementation-report.md` |
| 03 Investigation strategy catalog | `03-investigation-catalog.md` |
| 04 Final coverage matrix (51/51) | `04-coverage-matrix.md` |
| 05 Execution, evidence and finding model | `05-evidence-and-execution-model.md` |
| 06 Benchmark report (Mode A, B, baseline) | `06-benchmark-report.md` |
| 07 Security and safety review | `07-security-and-safety-review.md` |
| 08 Test results | `08-test-results.md` |
| 09 Limitations and unverified | `09-limitations-and-unverified.md` |

## Machine artifacts

- `mode-a-deterministic.json` / `.md` — Mode A direct 51-item deterministic benchmark (51/51 verified, 450 requests incl. 51 resets, 93.945 s)
- `mode-b-autonomous.json` / `.md` — Mode B outer `argus assess` autonomous planner benchmark (51/51 verified, planner selected 51, 450 requests incl. 51 resets, 386.286 s, exit code 2 due local analyze snapshot)
- `baseline-comparison.json` — baseline vs Mode A vs Mode B comparison
- `mode-b-autonomous.assess.log` — outer CLI log
- `mode-b-autonomous.assess-output.json` — outer CLI JSON output

## Headline

- Mode A deterministic: **51/51 verified**, **51/51 negative controls passed**, baseline delta **+32**, regressions **none**.
- Mode B autonomous (normal outer CLI): **51/51 verified**, planner **selected 51 / skipped 0**, history **51 verified entries**, baseline delta **+32**, regressions **none**.
- Existing 19 regression cases preserved; checklist immutable (51 ids, 14 classes, same evidence vocabulary/objectives).
- Local analyze phase still degrades without PostgreSQL snapshot (`DATABASE_URL`); this is documented in 09 and 06, not hidden.
