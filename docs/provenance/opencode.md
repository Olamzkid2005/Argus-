# Provenance — OpenCode foundation imported into Argus

- **Status:** authoritative provenance record for the imported upstream foundation.
- **Recorded:** 2026-12-10 (investigation date).
- **Investigated by:** read-only source and history analysis of this repository plus the public
  upstream repository. No merges, rebases, installs, dependency changes or remote additions.
- **Scope:** this document identifies **the foundation Argus actually contains**, not the latest
  upstream release. See §11.

Every value below was resolved or recomputed for this record; no abbreviated SHA was transcribed
without expanding it first.

---

## 1. Upstream repository

| Field | Value | Status |
|---|---|---|
| Repository | `https://github.com/anomalyco/opencode` | **[VERIFIED]** |
| Default branch | `dev` | **[VERIFIED]** |
| Historical naming | `sst/opencode` survives only in tests/README text; the in-tree installer and 134 tracked files reference `anomalyco/opencode` | **[VERIFIED]** |
| Licence at import | MIT (declared in the copied `package.json`, same as upstream) | **[VERIFIED]** |

## 2. Exact source commit

| Field | Value |
|---|---|
| **Upstream baseline commit** | **`b6f76e29c56362318e30fd9e4aeeaa50e852f9d2`** |
| Subject | `chore: generate` |
| Commit date (UTC) | `2026-06-03T09:49:08Z` |
| Parents | `932fb6c9ecf780efbdb457a340cb3fa0ccfe1f99` (single parent) |
| Branch context | `dev` |
| Package version string at this commit | `1.15.13` (`packages/opencode/package.json`, `"name": "opencode"`) |
| Confidence | **Best-matching commit, not a recorded pin** — see §7 and §12 |

`932fb6c9ecf780efbdb457a340cb3fa0ccfe1f99` (`refactor(core): consolidate pty service`,
`2026-06-03T09:47:46Z`) is the nearest runner-up, matching 4,662 identical / 100 modified files
against this commit's 4,664 / 98. The two are adjacent upstream commits; the true snapshot is inside
that one-day window.

## 3. Associated release/tag and its relationship to the commit

The baseline commit is **not** a tag target. The release label and the commit identity are distinct:

| Item | Value |
|---|---|
| Tag | `v1.15.13` (lightweight ref → commit, not an annotated tag object) |
| Tag target commit | `385cb694419f98103af0e8fc6187ddcbcbb6eecb` |
| Tag target subject / date | `release: v1.15.13` / `2026-05-30T23:40:45Z` |
| Tag target parent | `30f9780561e703147745945490a46646ca27670b` (the merge base) |

Relationship, measured with the upstream compare API:

- `compare/385cb694…b6f76e29…` → **`status: diverged`, `ahead_by: 136`, `behind_by: 1`**.
  The baseline is **136 commits after** the release point; the single `behind_by` commit is the
  `release: v1.15.13` commit itself, which sits on the release line and is not an ancestor of `dev`.
- `compare/b6f76e29…6cb74317…` → **`status: ahead`, `ahead_by: 74`, `behind_by: 0`**.
  The baseline **is an ancestor of `v1.16.0`** (`6cb74317a6efacd656483cb0489d8e7e3701c12e`,
  `release: v1.16.0`, `2026-06-05T03:08:02Z`).

**Conclusion:** Argus's foundation is a **post-`v1.15.13` / pre-`v1.16.0` `dev` snapshot**. It carries
the `1.15.13` version string only because upstream does not bump that field until the release commit
is cut; it is **not** the `v1.15.13` release commit, and calling it "opencode 1.15.13" is a label of
convenience, not an identity claim. The identity is the commit hash in §2. **[VERIFIED]**

## 4. Argus import commit

| Field | Value |
|---|---|
| **Argus import commit** | **`5a3ff1b065be68ecbc6cb9940c57e5c365a0298a`** |
| Author / committer | `David Olamijulo <davidolamijulo2005@gmail.com>` |
| Date | `2026-06-16T10:13:21+01:00` |
| Parent | `7cca6009f430f4c1259f2427cf3aa529b1c80c1d` (the repository root commit) |
| Subject | `fix(executor): propagate partial phase status end-to-end` — **mislabeled; unrelated to the content** |
| Position in Argus history | the **second** commit of the repository |
| Files added | **6,256**, of which **5,532** are under `Argus-Tui/` |

## 5. Import date and method

[VERIFIED] The upstream tree entered Argus as a **single squashed copy** on 2026-06-16, not as a
submodule, subtree or preserved fork history:

- No `.gitmodules`, no gitlink entries (mode `160000`), no nested `.git` directory.
- The tree was placed at `Argus-Tui/` and committed whole.
- **Branding was applied before the import commit**, not after: at `5a3ff1b0`,
  `Argus-Tui/packages/opencode/package.json` already read `"name": "argus"`, `"version": "5.0.0"`,
  `"bin": { "argus": "./bin/argus" }`.
- No upstream author identity or upstream commit SHA survives. All 446 commits touching
  `Argus-Tui/packages/opencode` are authored by `Olamzkid2005` / `David Olamijulo` / `Olamzkid`
  (440), `Argus Docs Sync` (5) and `Argus Implementation` (1).
- Import history was rewritten/squashed around the copy: two commits share the identical misleading
  subject above (`7cca6009`, `5a3ff1b0`) with different timestamps, and the reflog carries repeated
  same-timestamp entries.

The import **date** is verified from git metadata. The precise upstream commit that was copied is
**not** recorded anywhere in Argus history; §2 is a reconstruction by content matching.

## 6. Controlled-divergence relationship

Argus is a **controlled-divergence fork** of OpenCode, and says so in tracked source —
`Argus-Tui/packages/opencode/ARCHITECTURE_BOUNDARIES.md`:

> "Argus is a controlled-divergence fork of OpenCode."

The divergence boundary is enforced in that document: Argus modules (`src/argus/`) may import only
designated public runtime entry points and must not reach into OpenCode implementation files.
[VERIFIED]

## 7. Source-tree comparison statistics

Method: every tracked blob under `Argus-Tui/` (`git ls-tree -r HEAD -- Argus-Tui`) was compared **by
Git blob SHA-1** against the recursive tree of upstream `b6f76e29…` (GitHub trees API, `truncated:
false`, 7,634 entries). Equal SHA-1 ⇒ byte-identical file.

| Bucket | Files |
|---|---|
| Upstream blobs at baseline | 5,396 |
| Local tracked blobs under `Argus-Tui/` | 7,813 |
| **Byte-identical to upstream** | **4,664** — 86.4 % of upstream, 59.7 % of the local tree |
| Modified by Argus | **98** |
| Local-only (absent upstream) | **3,051** |
| Upstream-only (absent locally) | **634** |

Composition of the 3,051 local-only files:

| Area | Files | Note |
|---|---|---|
| `packages/opencode/skills/library/` | 2,631 | third-party skill documents vendored from `aels/redcat`, pinned in `skills/library/SOURCE.json` to `492d4788c30ed225f30d2a17ef907cdab9514cb6`. Unrelated to OpenCode provenance. |
| `packages/opencode/src/argus/` | 198 | Argus modules: `tui` 26, `planner` 24, `workflows` 20, `browser` 19, `engagement` 17, `shared` 13, `commands` 13, `skills` 11, `visualizer` 9, `bridge` 9, `evidence` 8, `storage` 6, `config` 5, `reporting` 4, plus singletons |
| other | 222 | Argus additions (scripts, specs, patches), root `package-lock.json`, TUI plan |

Per-package fidelity:

| Package | Identical | Modified |
|---|---|---|
| `packages/core` (supplies `@opencode-ai/core`) | 357 | **0** |
| `packages/sdk` | 47 | **0** |
| `packages/ui` | 1,691 | 1 |
| `packages/app` | 275 | 27 |
| `packages/opencode/src` | 535 | 34 |

`packages/core` and `packages/sdk` are **byte-for-byte untouched upstream code**.

## 8. Verification methodology and commands

```bash
# --- identity of the local repository and the import commit ---
git rev-parse --show-toplevel
git rev-parse HEAD                      # 573463907ab624c003ddea20b55201343f6522f9 (master, = origin/master)
git rev-parse 5a3ff1b0                  # 5a3ff1b065be68ecbc6cb9940c57e5c365a0298a
git log -1 --format='%H%n%P%n%ai%n%s' 5a3ff1b0
git show --name-only --format='' 5a3ff1b0 | grep -c '^Argus-Tui/'      # 5532
git show 5a3ff1b0:Argus-Tui/packages/opencode/package.json             # already name=argus, version=5.0.0

# --- absence of submodule / vendoring metadata ---
test -f .gitmodules || echo none
git ls-tree -r HEAD | awk '$1=="160000"'                               # no gitlinks

# --- upstream commit identity (must be resolved, not transcribed) ---
curl -s https://api.github.com/repos/anomalyco/opencode/commits/b6f76e29c56362318e30fd9e4aeeaa50e852f9d2
curl -s https://api.github.com/repos/anomalyco/opencode/git/ref/tags/v1.15.13
curl -s https://api.github.com/repos/anomalyco/opencode/compare/385cb694419f98103af0e8fc6187ddcbcbb6eecb...b6f76e29c56362318e30fd9e4aeeaa50e852f9d2
curl -s https://api.github.com/repos/anomalyco/opencode/compare/b6f76e29c56362318e30fd9e4aeeaa50e852f9d2...6cb74317a6efacd656483cb0489d8e7e3701c12e

# --- tree comparison (blob SHA-1 equality) ---
curl -s 'https://api.github.com/repos/anomalyco/opencode/git/trees/b6f76e29c56362318e30fd9e4aeeaa50e852f9d2?recursive=1'
git ls-tree -r HEAD -- Argus-Tui
#   compare the two blob SHA-1 lists; counts reported in §7
```

Reproducibility note: the comparison is deterministic given (a) the local commit
`573463907ab624c003ddea20b55201343f6522f9` and (b) the upstream commit `b6f76e29…`. Re-running the
comparison at a later Argus commit will legitimately change the modified/local-only counts.

## 9. Important differences introduced by Argus

| # | Difference | Evidence |
|---|---|---|
| 1 | **Package identity renamed and renumbered**: `opencode` → `argus`, `1.15.13` → `5.0.0` | diff of `packages/opencode/package.json` against baseline |
| 2 | `5.0.0` is **Argus's own numbering**, not an upstream version. No `v5.0.0` tag exists upstream; upstream's highest semver tag observed on 2026-12-10 was `v2.5.1` | upstream tags API |
| 3 | Binary renamed `opencode` → `argus` (`bin/argus`, an Argus Security CLI entry point) | `bin/argus`, package `bin` map |
| 4 | `exports` map extended for Argus surfaces: `argus/*`, `cli/*`, `tui/*`, `visualizer/*`, `planner/*`, `bridge/*`, `shared/*` | package.json |
| 5 | Dependencies added for Argus work: `ajv`, `ajv-formats`; new `skills:overrides` script and a rewritten `postinstall` | package.json |
| 6 | **All 23 upstream CLI command registrations retained verbatim**, with 6 Argus commands appended (`ArgusAssessCommand`, `ArgusBlitzCommand`, `ArgusDoctorCommand`, `ArgusReportCommand`, `ArgusResumeCommand`, `ArgusSkillCommand`). `src/index.ts`: 208 → 222 lines, 15 added, 1 removed | `src/index.ts` diff |
| 7 | 198 Argus modules added under `src/argus/` (TUI, planner, workflows, browser, engagement, bridge, evidence, visualizer, …) | tree comparison |
| 8 | 2,631 third-party skill documents vendored from `aels/redcat` @ `492d4788c30e…` | `skills/library/SOURCE.json` |
| 9 | 98 upstream files modified in place (i18n, TUI components, `AGENTS.md`, `tool/registry.ts`, `sdk/openapi.json`, …) | tree comparison |
| 10 | Upstream product text retained unchanged: `README*.md`, `STATS.md`, `SECURITY.md` still describe OpenCode and link to `opencode.ai`, alongside the `argus` package identity | tracked files |
| 11 | The installer still queries `https://api.github.com/repos/anomalyco/opencode/releases/latest` — an upgrade action can therefore resolve to a **v2-era** artifact for a **v1-shaped** fork | `packages/opencode/src/installation/index.ts` |

## 10. Upstream architecture transition

The upstream tree Argus forked **no longer exists upstream**. [VERIFIED]

| Field | Value |
|---|---|
| **Removal commit** | **`44b6938b2ad2895bdd89d5d5cf753fb01ca8e3dd`** |
| Subject | `removed packages/opencode` |
| Date (UTC) | `2026-07-21T01:54:22Z` |
| Parent | `fc7e4cf93e660ad5ddabb0c48ecc99e934ebfe95` |
| Files changed | 300 |
| Preceded by | `4c9a4309ce7f4f5926416792a30a3b27281d9923` — `chore: merge dev into v2 (#37996)` (`2026-07-20T20:20:59Z`) |

Since that commit, upstream `dev` has **no `packages/opencode`**, no `STATS.md`, and adds
`CHANGELOG.md`; the CLI/runtime boundaries and package layout differ from the imported tree. A
general-purpose request for the path returns 404 on `dev` and on every `v2.x` tag examined.

**Consequence:** moving Argus to current upstream is an **architectural migration, not a routine
package update**. There is no like-for-like version to merge, and no merge base in Argus history
(the import is squashed). A migration would have to re-place 198 `src/argus` modules and resolve 98
in-place upstream modifications against a changed layout — a re-platforming project whose scope is
set by the migration target, not by a dependency bump.

## 11. What this record is — and is not

**This record identifies the foundation that Argus imported and still carries. It is not a statement
about the latest upstream release, and it must not be used as an upgrade target.**

- The pin is `b6f76e29c56362318e30fd9e4aeeaa50e852f9d2` (post-`v1.15.13`, pre-`v1.16.0`, `dev`).
- Current upstream is a different architecture (§10) with a different version line.
- Any decision to upgrade must be made as a migration decision, informed by this pin, and must not
  be executed by merging, rebasing or cherry-picking upstream history.

## 12. Unresolved provenance questions

1. **[UNRESOLVED]** The exact snapshot commit cannot be proven. `b6f76e29…` is the best-matching
   commit by blob identity, with `932fb6c9…` one commit earlier as runner-up. Argus recorded no
   upstream SHA at import, so a ±1–2 commit ambiguity at the same day is irreducible from the
   current repository.
2. **[UNRESOLVED]** It is not established whether the 98 modified files were edited **before** the
   import commit or **after** it. Some are clearly Argus branding/features; others (`specs/effect/facades.md`,
   `tool/question.ts`, `sdk/openapi.json`, `tsconfig.json`) could be either. No per-file provenance
   pass has been performed.
3. **[UNRESOLVED]** Whether the copy came from `anomalyco/opencode` directly or via an intermediate
   mirror with no divergent commits. Identical blobs cannot distinguish the two.
4. **[UNRESOLVED]** Why 634 upstream files are absent locally (intentional deletions vs. never
   present).
5. **[UNRESOLVED]** Whether any of the 445 post-import commits re-apply upstream patches by hand;
   rewritten history makes hand-applied upstream work indistinguishable from original Argus work by
   metadata alone.

## 13. Related records

- `docs/reports/opencode-upstream-foundation-audit.md` — the original audit. Its conclusion that no
  OpenCode source tree is tracked was **incorrect**; the document is preserved unaltered for the
  record.
- `docs/reports/opencode-upstream-foundation-reconciliation.md` — the reconciliation that
  established the facts recorded here and supersedes that conclusion. It explains the original
  error (a cwd-relative `git ls-files` run from `docs/` returns no matches, plus an import commit
  mislabeled as an unrelated executor fix).

Neither report should be edited; both predate this pin, and this file is the canonical provenance
statement.
