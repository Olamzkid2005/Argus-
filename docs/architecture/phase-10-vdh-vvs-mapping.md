# Phase 10 — VDH/VVS mapping onto the existing Argus lifecycle

This note records how the two Cloudflare stages named in
`docs/2026-12-04-agentic-harness-intel.md` (S12) map to services Argus already
has. It is documentation and integration guidance, not a new engine.

| VDH/VVS stage | Argus service | Notes |
|---|---|---|
| Recon | `orchestrator_pkg/recon.py`, `phases.py` (`recon`) | Existing tool pipeline; no new stage. |
| Hunt | `orchestrator_pkg/scan.py`, `phases.py` (`scanning`) | Live finding emission and the new observation index. |
| Validate | `argus verify`, `runtime/fix_gate.py`, `security_coverage` verified dimension | A claim is not a validation; the fix gate requires post-claim evidence. |
| Gapfill | `orchestrator_pkg/planning/exploration_planner.py`, `adaptive_planner.py` | Existing planner frontier and coverage gaps. |
| Dedup | `agent/observation_index.py` + `DuplicateWorkGate` | Identity excludes the source tool; provenance is appended. |
| Trace | `attack_graph.py`, `attack_composition/` | Chains remain hypotheses, not proof. |
| Feedback | `agent/continuity_memory.py`, `agent/engagement_observations.py` | The journal is canonical; the observation index is a projection. |
| Report | `reporting/`, `cli/cmd/report.py`, `security_coverage/reporting.py` | Coverage dimensions stay separate. |
| VVS Dedup | Same observation index | A later pass adds provenance, never replaces a source. |
| VVS Judgment | `runtime/fix_gate.py` | `fixed` requires a new observation after the claim; failed/inconclusive stay unproven. |
| VVS Fixing | Remediation verification records | Append-only; a status edit cannot manufacture a pass. |

## Deliberate limits

- The observation index is not a second canonical history. It can be rebuilt
  from `OBSERVATION_RECORDED` journal events.
- It does not merge two separately verified findings, two parameters, or two
  payloads; those have different identities.
- Per-stage model selection remains on the existing `LLMReviewConfig`,
  `LLMPayloadConfig` and `LLMAgentConfig` roles. No provider registry was added
  and no stage silently falls back to an unrelated model.
