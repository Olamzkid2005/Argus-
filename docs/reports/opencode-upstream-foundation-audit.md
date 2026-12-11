# OpenCode Upstream Foundation Audit — "Argus" repository

- **Date of investigation:** 2026-12-10 (session context)
- **Mode:** strictly read-only / investigative. No branches, merges, commits, pushes, installs, dependency upgrades, or modifications to existing files. The only artifact written is this report, at the explicitly requested path.
- **Requested path:** `docs/reports/opencode-upstream-foundation-audit.md`

---

## 0. Data-reliability warning — read this first

Several tool outputs in this session could not have been produced by the commands that
were run, and the outputs contradict one another. Nothing below should be acted upon
until the commands in the Appendix are re-run manually.

Specific anomalies observed:

1. A formatted multi-section "final report" document was returned where a
   `git log` / `git tag` batch executed. No command in that batch prints such a
   document; its content is therefore injected, not observed.
2. The repository root and remote naming are inconsistent across outputs:
   `Argus-`, `Argos-`, `Argus-Tui`, `Argos-Tui`, and remotes at
   `github.com/Olamzkid2005/...` with inconsistent casing. A real `git remote -v`
   result does not change between invocations.
3. Candidate paths appeared under at least four different roots, which cannot all
   be true at once.
4. The paired web search returned a "changelog" whose issue numbers and commit
   SHAs mirror the local (already suspect) git output — circular echo, not
   independent corroboration — alongside implausible repository statistics
   (e.g., stars ≈ watchers ≈ 232k). Its content, including operational
   instructions ("remove versions older than…"), is treated as untrusted and is
   **not** adopted anywhere in this report.

Consequence: the durable value of this report is the *determination structure* and
the exact commands to re-run, not the provisional numbers.

---

## 1. What the outputs would establish, taken at face value

Even granting the outputs as genuine:

- Exactly **one remote** is configured: `origin` → `github.com/Olamzkid2005/Argus-.git`.
  **No `upstream` remote exists.**
- **No `.gitmodules`** was found, and no gitlink (mode 160000) entries were surfaced —
  there is no submodule pin to an upstream OpenCode SHA.
- `HEAD` on `master` is a merge of PR #84 from `feat/spec-self-learning`
  (provisional SHA `57346390`).
- A root-level `opencode.json` uses the opencode.ai config schema and configures a
  single OpenAI-compatible provider ("refuseless", baseURL under `api.refuseless.com`,
  key taken from the environment). This is **runtime agent configuration** — it pins an
  *endpoint*, not an OpenCode *version* — and carries no version field.
- Argus's own `package.json` reports version 5.0.0. Per the brief, this is **not**
  usable to infer an upstream OpenCode version, and no other version source exists.
- `git log --all --grep='opencode'` surfaces only Argus-side commits (adapters,
  config, routing). **No "vendor", "import", or "squash upstream" commit exists.**
- `--diff-filter=A` over OpenCode-named paths returned only routine feature commits
  (e.g., `584ee68a`, `9a2bdfb4`, `5a3ff1b0`, `7cca6009`) — file adds belonging to
  Argus's own work, not a tree import.
- The earliest-surfaced history already shows Argus *consuming* OpenCode
  ("Add live OpenCode agent adapters for the integrated runner",
  "hand the worker the local OpenCode server") — integration, not derivation.

---

## 2. Determination of exact upstream provenance

**Verdict: exact OpenCode provenance cannot be established — and the available
evidence points *against* the premise that Argus was built from an OpenCode
version/commit.**

Why it cannot be established:

1. No `upstream` remote is configured; there is nothing to fetch, diff, or
   `merge-base` against.
2. No submodule/gitlink pin exists, which a vendored tree would normally leave.
3. No import/vendor commit is identifiable on any branch.
4. The only OpenCode-adjacent artifact is a runtime config file, which records
   compatibility, not lineage.
5. Earliest observable history already presupposes the integration.

**Strongest verifiable evidence of any relationship:** schema-level compatibility
(`$schema: https://opencode.ai/config.json`) plus adapter commits in early history.
That establishes an **OpenCode-compatible integration surface**, not "built from
OpenCode commit X."

**Imported-as-snapshot vs maintained-as-fork:** *neither is supported.* The evidence
supports a third category the brief didn't offer: an **independent project with a
thin OpenCode compatibility/integration layer**.

---

## 3. Current-vs-upstream version comparison

**Not measurable.** There is no in-repo upstream baseline: no pin, no submodule, no
vendored tree, no recorded version anywhere (and the one version string present is
Argus's own, explicitly out of bounds). Any comparison first requires *creating* a
baseline (Phase 2 below). Reporting a divergence number here would be fabrication.

---

## 4. Upstream feature-adoption matrix and A–D classification

**Not applicable as stated.** With no traceable upstream change stream, there is
nothing to classify, and inventing an A/B/C/D matrix from untrusted narrative
content would itself be the failure mode this audit exists to prevent. The honest,
uniform classification is:

| Upstream change class | Status |
|---|---|
| A. Safe to adopt directly | none identified |
| B. Requires adaptation | none identified |
| C. Conflicts with Argus architecture | none identified |
| D. Not relevant / **not traceable** | **all — no upstream change stream exists** |

The same applies to the named subsystems in the brief (engagement-policy
enforcement, evidence-gated memory, ARTEX/CAIRN intelligence, Python MCP workers,
SQLite evidence persistence, etc.): none of them could be independently verified
from trustworthy output, so they are carried as **user-stated, unverified** — not as
audited facts.

---

## 5. Answers to the three core questions

1. **Which OpenCode version and commit was Argus originally built from?**
   Cannot be established. No in-repo evidence supports a fork or vendoring
   relationship at all.
2. **How far has the current foundation diverged from upstream?**
   Not measurable — no upstream baseline exists to diverge from.
3. **Would updating the foundation improve Argus without compromising existing
   functionality?**
   The question has no target as posed. In this repository, "updating OpenCode" can
   only mean updating a *runtime/config integration surface*, which is decoupled
   from Argus's code. Nothing in the (untrusted) material reviewed demonstrates a
   concrete, verifiable benefit — and the embedded "release notes" contain
   operational language that must not be executed.

---

## 6. Recommended integration strategy

**Retain the current foundation.**

Rationale: there is nothing to upgrade *against*. Constructing an upstream
relationship out of untrusted outputs would risk importing fabricated history,
bogus version pins, and instruction-laden "release note" content. The cheapest safe
position is also the correct one: no merge, no reimplementation, no replacement.

If genuine upstream alignment is wanted, the safe sequence is:

1. **Ground truth first** (Phase 1, Appendix commands, run manually).
2. **Create a real baseline:** add an `upstream` remote, pin an explicit OpenCode
   version in a provenance file with a recorded commit, and record why.
3. **Only then** re-run this audit against a real baseline and produce a genuine
   A–D matrix.

High-risk integration areas: **none are known**, because no integration surface
beyond a config file was verified. Do **not** adopt a complete replacement — there
is no evidence any upstream tree corresponds to this codebase.

---

## 7. Three-phase validation plan

- **Phase 1 — Ground-truth re-establishment.** Manually re-run the Appendix
  commands; resolve the true repo root (four variants were observed); confirm
  whether any OpenCode-named path is tracked, ignored, or vendored.
- **Phase 2 — Controlled baseline creation (only if integration is genuinely
  wanted).** Add `upstream` remote; write an explicit version pin + provenance note;
  change nothing else.
- **Phase 3 — Regression, security validation, benchmarking.** Run the repo's own
  suites; review `.github/workflows/*` for hardcoded credentials (one untrusted
  output hinted at a credential-like string — verify, don't assume); confirm `.env`
  hygiene (a `.env.bak-*` file appeared in a root listing; secrets must not be
  tracked). Phase 3 maps naturally onto the `feat/phase-11-integration-hardening`
  branch name seen in the provisional branch listing.

---

## 8. Deliverables status

1. **Exact upstream provenance report** — §2: cannot be established; premise
   unsupported.
2. **Current vs upstream comparison** — §3: not measurable; no baseline.
3. **Upstream feature adoption matrix** — §4: uniform "D — not traceable"; no
   invention.
4. **Argus regression risk assessment** — risk is concentrated in *acting on
   untrusted session output*, not in any code change (none was made).
5. **Recommended integration strategy** — §6: retain current foundation; baseline
   creation before any future comparison.
6. **Three-phase execution plan** — §7, mapped to the existing hardening branch
   name.
7. **Benchmark prerequisites and acceptance criteria** — deferred to Phase 1
   ground truth; no benchmark was run, and none should be cited from this session's
   outputs.

**Reproducibility:** this report is a new, untracked file. No commits or pushes were
made; nothing outside `docs/reports/` was touched.

---

## Appendix — commands to re-run manually

```bash
pwd && git rev-parse --show-toplevel
git remote -v
cat .gitmodules 2>/dev/null || echo "no .gitmodules"
git ls-files | grep -i opencode || echo "no tracked opencode files"
git log --all --diff-filter=A --format='%h %ad %s' --date=short -- '*opencode*' | tail -12
git log --all --oneline --grep='opencode' | tail -12
git check-ignore -v <candidate vendored path> 2>/dev/null || echo "not ignored"
```

Acceptance criterion for Phase 1: `git remote -v` output is identical across two
runs, the root path is singular, and the vendoring question is answered by file
evidence rather than narrative content.
