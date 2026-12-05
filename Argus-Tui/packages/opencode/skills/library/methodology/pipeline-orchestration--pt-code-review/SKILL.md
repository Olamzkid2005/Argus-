---
name: pt-code-review
description: Stage 3 (optional) — targeted secure code review: trace data flows source→sink, confirm or refute each code-routed threat objective, triage scan candidates, and file findings (tier Potential, one file each) per finding-schema.md while updating the test-objectives ledger. Use AFTER /pt-code-scan, BEFORE /pt-dynamic-plan. Trigger phrases: "code review", "secure code review", "triage SAST findings", "review the code", "przegląd kodu".
---

# /pt-code-review — Secure Code Review (Stage 3)

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Targeted manual/AI secure code review — trace data flows source→sink, **confirm or refute each
code-routed threat objective**, and triage the scan candidates (dropping false positives). Files real
issues as **one file per finding** (`source: code`, tier **Potential**, CVSS-scored) per
`foundation/finding-schema.md`, and updates its own rows in the `test-objectives.md` living ledger.
Static review yields **Potential** — never `verified` (that needs live evidence; the tier-integrity
invariant).

## When to use, when to skip

- **Use** to produce evidence-grounded code findings + code-stage coverage.
- **Skip the whole code stage** if black-box (`repo_access: false`) → `/pt-dynamic-plan`.

## Initial Response

- **With `<engagement-id>`**: proceed to Step 0.
- **Without**: print `Usage: /pt-code-review <engagement-id>.` and STOP.

## Inputs

- **`code/review-map.md`** — **[blocking]** (what to review, keyed to `TM-NNN`).
- **`test-objectives.md`** — **[blocking]** (the `code`/`both` rows to resolve; ledger to update).
- **Source repositories** — **[blocking]**.
- **`scope.md`** — **[blocking]** (`readiness ≠ blocked`).
- **Scan candidates** (from `/pt-code-scan`) — *[optional]* — triage inputs.

## Process

### Step 0: Validate + resume
Validate scope + inputs. **Resume:** findings are append-only (`F-NNN` never reused); ledger writes are
idempotent per row; do not re-triage already-filed candidates. Never reset the ledger.

### Step 1: Review + triage
For each `code`- and `both`-routed `TM-NNN`: trace source→sink and **confirm or refute** it. Triage
scan candidates against the code — confirm real issues, drop false positives (record why).

### Step 2: File findings (`finding-schema`)
Each confirmed issue → `findings/F-NNN-<slug>.md`: `source_stage: code`, `confidence: potential`,
`finding_class` ∈ §4.1 vocab, `traceability` (`tm_id` / `surface_ids` / `asset_ids`), CVSS v4,
`standard_refs` incl. CWE, **evidence = `code-ref` (`file:line`)**. Flag anything needing live proof
`verify-dynamically`.

### Step 3: Update the ledger + write the stage summary
Per `test-objectives-schema` §3 write-ownership (only *your* routed rows, only living cells):
- **`stage: code`** → terminal: `tested-vulnerable` (≥1 Potential `finding_ref`) or `tested-secure` (refuted).
- **`stage: both`** → `in-progress` + attach the Potential `finding_ref`; `/pt-dynamic-analyze` sets the terminal.
Write `code/code-review-report.md` — a narrative summary (coverage lives in the ledger, not here).

## Outputs

- `findings/F-*.md` — `source: code`, tier `potential`, some flagged `verify-dynamically`.
- Updated `test-objectives.md` — the code-routed rows' status/outcome/finding-refs.
- `code/code-review-report.md` — narrative stage summary (shape: `foundation/artifact-templates.md`).

## Handoff

```bash
echo -n "/pt-dynamic-plan <engagement-id>" | pbcopy 2>/dev/null || echo -n "/pt-dynamic-plan <engagement-id>" | clip.exe 2>/dev/null || echo -n "/pt-dynamic-plan <engagement-id>" | xclip -selection clipboard 2>/dev/null || true
```

```
✓ code review done — findings: <n> Potential (<k> to verify-dynamically) · ledger: code rows resolved

Next step:
  → /pt-dynamic-plan <engagement-id>   (✓ copied to clipboard)
```

## Relationship to other skills

- **Upstream:** `/pt-code-map` (map), `/pt-code-scan` (candidates).
- **Downstream:** `/pt-dynamic-plan` verifies the `verify-dynamically` Potentials + the dynamic/both
  objectives; `/pt-dynamic-analyze` may **promote** a Potential to `verified`. Code findings are
  **optional** inputs to Stage 4 / the report.

## Interactive prompts — host-agnostic

When triage genuinely needs an operator decision (accept-risk vs finding, ambiguous severity), use
whichever interactive-question tool the host exposes (`AskUserQuestion` / `ask_question` / plain-message
fallback). Default to deterministic, evidence-grounded triage; ask only when it truly can't be resolved
from the code.

## Critical guardrails

- **Static yields Potential, never Verified.** Only live evidence (Stage 4) grounds `verified` — the tier-integrity invariant.
- **Write-ownership.** Update only your `code`/`both` rows and only their living cells; never a `dynamic` row, static definitions, or another stage's rows.
- **Evidence-grounded.** Every finding cites a `code-ref` (`file:line`); no finding without an anchor.
- **Flag, don't verify.** Route anything needing a live probe to `verify-dynamically`.

## What this skill does NOT do

- Does not run the live target or promote a finding to `verified` (that's `/pt-dynamic-analyze`).
- Does not set `dynamic`/`both` terminal ledger statuses, or write to `context/archive/`.

## References

- Finding contract: `context/foundation/finding-schema.md` (fields, tiers, `finding_class` §4.1, grounding §3).
- Ledger contract: `context/foundation/test-objectives-schema.md` (§3 write-ownership, §5 status + verdict mapping).
