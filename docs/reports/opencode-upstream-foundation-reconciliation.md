# OpenCode Upstream Foundation — Reconciliation Report

- **Date of investigation:** 2026-12-10 (session context)
- **Mode:** strictly read-only. No source modifications, no installs, no dependency changes, no
  upstream remote added, no rebase/cherry-pick/merge, no commits, no pushes. The prior report
  `docs/reports/opencode-upstream-foundation-audit.md` is preserved unmodified. The only artifact
  written is this file.
- **Supersedes:** the conclusion of `docs/reports/opencode-upstream-foundation-audit.md` §2/§3/§6.
- **Labels used throughout:** **[VERIFIED]** observed directly this session · **[INFERRED]** follows
  from verified evidence but is not directly observed · **[UNRESOLVED]** cannot be established with
  available evidence.

---

## 1. Verified repository identity

All commands were run at the repository root; no summary from an earlier session was reused.

| Fact | Value | Status |
|---|---|---|
| `pwd` | `/Users/mac/Documents/Argus-` | **[VERIFIED]** |
| `git rev-parse --show-toplevel` | `/Users/mac/Documents/Argus-` | **[VERIFIED]** |
| `git rev-parse HEAD` | `573463907ab624c003ddea20b55201343f6522f9` | **[VERIFIED]** |
| Current branch | `master` | **[VERIFIED]** |
| `git remote -v` | single remote: `origin` → `https://github.com/Olamzkid2005/Argus-.git` (fetch+push). No `upstream` remote. | **[VERIFIED]** |
| `git status --short --branch` | `## master...origin/master`, plus two untracked paths (`docs/audit/spec-pg-integration-report.md`, `docs/reports/`). Working tree otherwise clean. | **[VERIFIED]** |
| Local HEAD vs `origin/master` | **identical** — `0 0` ahead/behind, both `573463907a…` | **[VERIFIED]** |
| Public GitHub default branch | `master` @ `573463907ab624c003ddea20b55201343f6522f9` ("Merge pull request #84 from Olamzkid2005/feat/spec-self-learning") | **[VERIFIED]** |
| `Argus-Tui/packages/opencode/package.json` on public default branch | HTTP 200 | **[VERIFIED]** |
| `Argus-Tui/packages/opencode/src/index.ts` on public default branch | HTTP 200 | **[VERIFIED]** |

**Consequence:** there is no local/remote divergence to explain, and no commit is "responsible for a
difference". The public default branch and the local checkout are the same commit. The premise that
the repository contains the two claimed files is **confirmed**, and the previous audit's claim that
no OpenCode source tree is tracked is **false**.

---

## 2. Verified embedded source tree

| Check | Result | Status |
|---|---|---|
| `Argus-Tui/packages/opencode` exists on disk | yes | **[VERIFIED]** |
| Tracked by Git | yes — **3,983** tracked paths match `opencode`; **7,813** tracked paths live under `Argus-Tui/` (of **9,470** total tracked files) | **[VERIFIED]** |
| `git check-ignore -v packages/opencode/package.json` | not ignored (tracked) | **[VERIFIED]** |
| `package.json` exists at HEAD | yes | **[VERIFIED]** |
| `Argus-Tui/packages/core` exists | yes — alongside `app, cli, containers, desktop, docs, effect-drizzle-sqlite, effect-sqlite-node, enterprise, extensions, function, http-recorder, identity, llm, opencode, plugin, script, sdk, slack, stats, storybook, ui, web` | **[VERIFIED]** |
| Submodule / gitlink pin | none — no `.gitmodules`, no mode-160000 entries, no nested `.git` | **[VERIFIED]** |
| Present in *all* local worktrees | 29/29 under `.worktrees/` contain `Argus-Tui/packages/opencode` | **[VERIFIED]** |

**Self-identification at HEAD** (`packages/opencode/package.json`): `"name": "argus"`,
`"version": "5.0.0"`, `"bin": { "argus": "./bin/argus" }`, workspace dependencies
`@opencode-ai/core`, `@opencode-ai/sdk`, `@opencode-ai/llm`, `@opencode-ai/plugin`,
`@opencode-ai/ui`, `@opencode-ai/script`, `@opencode-ai/http-recorder` **[VERIFIED]**.

**CLI surface** (`packages/opencode/src/index.ts`): 208 upstream lines → 222 local lines, i.e.
**15 lines added and 1 removed**. All **23** upstream command imports
(`RunCommand, GenerateCommand, ConsoleCommand, ProvidersCommand, AgentCommand, UpgradeCommand,
UninstallCommand, ModelsCommand, ServeCommand, DebugCommand, StatsCommand, McpCommand,
GithubCommand, ExportCommand, ImportCommand, AttachCommand, TuiThreadCommand, AcpCommand,
WebCommand, PrCommand, SessionCommand, DbCommand, …`) are retained verbatim, with **6 Argus
commands appended**: `ArgusAssessCommand, ArgusBlitzCommand, ArgusDoctorCommand,
ArgusReportCommand, ArgusResumeCommand, ArgusSkillCommand` **[VERIFIED]**.

**First-party statement in tracked source** — `Argus-Tui/packages/opencode/ARCHITECTURE_BOUNDARIES.md`,
line 5: *"Argus is a controlled-divergence fork of OpenCode."* **[VERIFIED]**

---

## 3. Provenance findings

### 3.1 Import shape

| Question | Finding | Status |
|---|---|---|
| First commit introducing the package | `5a3ff1b0` — the repository's **second commit** (parent `7cca6009` is the root commit), committed 2026-06-16 10:13:21 +0100 by David Olamijulo | **[VERIFIED]** |
| Imported in one commit or developed incrementally? | **One commit.** `5a3ff1b0` adds 6,256 files, **5,532 of them under `Argus-Tui/`**, including `packages/opencode/package.json`, `packages/opencode/src/index.ts` and `Argus-Tui/README.md` | **[VERIFIED]** |
| Files touched after import | 446 commits touch `Argus-Tui/packages/opencode` — 1 import + 445 Argus-side changes | **[VERIFIED]** |
| Does history preserve original upstream commits? | **No.** Authors across all 446 commits: `Olamzkid2005` 328, `David Olamijulo` 101, `Olamzkid` 10, `Argus Docs Sync` 5, `David` 1, `Argus Implementation` 1. **Zero upstream authors** (no thdxr / adamdotdevin / opencode-agent). No upstream committer identity, no upstream commit SHAs | **[VERIFIED]** |
| Commit message reliability | **Unreliable.** The import commit's message is `fix(executor): propagate partial phase status end-to-end` — unrelated to its content. Two commits in that path share that identical message (`7cca6009`, `5a3ff1b0`) with different timestamps, and the reflog contains repeated same-timestamp entries — evidence that history was rewritten/squashed around the import | **[VERIFIED]** / **[INFERRED]** (rewrite by rebase) |
| Copied, modified, or independently implemented? | **Copied, then modified** — a *controlled-divergence fork*. Not a submodule, not a subtree, not an independent reimplementation | **[VERIFIED]** |

### 3.2 Independently recognizable upstream source

The embedded tree was matched against the public upstream monorepo **`anomalyco/opencode`**
(default branch `dev`; the in-tree installer already calls
`https://api.github.com/repos/anomalyco/opencode/releases/latest`, and 134 tracked files reference
`anomalyco/opencode`; residual `sst/opencode` strings survive only in tests) **[VERIFIED]**.

Method: every tracked blob under `Argus-Tui/` was compared **by Git blob SHA-1** against the
recursive tree of upstream candidate commits. Identical SHA ⇒ byte-identical file.

Best match found — upstream commit `b6f76e29c56362318e30fd9e4aeeaa50e852f9d2`
(`chore: generate`, 2026-06-03T09:49:08Z):

| Bucket | Files |
|---|---|
| Local tracked blobs under `Argus-Tui/` | 7,813 |
| Upstream blobs at baseline commit | 5,396 |
| **Byte-identical** | **4,664** (86.4 % of upstream blobs; 59.7 % of the local tree) |
| Modified by Argus | 98 |
| Local-only (absent upstream) | 3,051 |
| Upstream-only (absent locally) | 634 |

Composition of the 3,051 local-only files **[VERIFIED]**:

| Area | Files | Reading |
|---|---|---|
| `packages/opencode/skills/library/` | 2,631 | third-party skill documents vendored from `aels/redcat` (pinned in `skills/library/SOURCE.json` to `492d4788c30e…`), unrelated to OpenCode provenance |
| `packages/opencode/src/argus/` | 198 | Argus modules: `tui` 26, `planner` 24, `workflows` 20, `browser` 19, `engagement` 17, `shared` 13, `commands` 13, `skills` 11, `visualizer` 9, `bridge` 9, `evidence` 8, … |
| other `packages/opencode/*` | ~199 | Argus additions (scripts, specs, patches) |
| remainder | ~22 | root `package-lock.json`, patch, TUI redesign plan, misc. |

Per-package fidelity against the baseline **[VERIFIED]**:

| Package | Identical | Modified |
|---|---|---|
| `packages/core` | 357 | **0** |
| `packages/sdk` | 47 | **0** |
| `packages/ui` | 1,691 | 1 |
| `packages/app` | 275 | 27 |
| `packages/opencode/src` | 535 | 34 |

`packages/core` — which supplies `@opencode-ai/core` to the CLI — is **byte-for-byte untouched
upstream code**.

### 3.3 Branding delta

Diff of `packages/opencode/package.json` against upstream at the baseline **[VERIFIED]**:

```
- "version": "1.15.13"          + "version": "5.0.0"
- "name": "opencode"            + "name": "argus"
- "bin": { "opencode": … }      + "bin": { "argus": "./bin/argus" }
                               + "exports": argus/cli/tui/visualizer/planner/bridge/shared/*
                               + ajv, ajv-formats, skills:overrides, new postinstall
```

So **`5.0.0` is Argus's own renumbering** and `argus` is its own rename. Upstream's own version at
the same commit is **`1.15.13`** — the same number still present in the pristine tag
`v1.15.13`. README files, `SECURITY.md`, `STATS.md`, the `opencode.ai` links and the OpenCode
product text were **left in place**; only package identity, bin/exports and the Argus modules were
changed. **[VERIFIED]**

---

## 4. Exact upstream baseline

| Field | Value | Confidence |
|---|---|---|
| Upstream repository | `anomalyco/opencode` (historical `sst/opencode` naming survives in tests only) | **[VERIFIED]** |
| Upstream version in the copied `package.json` | `1.15.13` | **[VERIFIED]** |
| **Closest matching upstream commit** | **`b6f76e29c56362318e30fd9e4aeeaa50e852f9d2`** — `chore: generate`, **2026-06-03T09:49:08Z**, on `dev` | **[VERIFIED]** |
| Nearest runner-up | `932fb6c9ecf780efbdb457a340cb3fa0ccfe1f99` (`refactor(core): consolidate pty service`, 2026-06-03T09:47:46Z) — 4,662 identical / 100 modified | **[VERIFIED]** |
| Nearest release tag | `v1.15.13` → commit `385cb694…`, 2026-05-30T23:40:45Z — only 3,911 identical / 644 modified, so the snapshot is **post-release `dev`**, not the release tag | **[VERIFIED]** |
| Baseline is *not* | the current upstream `dev`: upstream **deleted `packages/opencode` on 2026-07-21** in commit `44b6938b…` ("removed packages/opencode"); the v2 line has no `packages/opencode`, no `STATS.md`, adds `CHANGELOG.md`, highest semver tag at time of check was `v2.5.1` | **[VERIFIED]** |

Bracketing evidence for the date window **[VERIFIED]**: the snapshot's dependency catalog pins
`@opentui/core 0.3.1`, `effect 4.0.0-beta.74`, `@pierre/diffs 1.1.0-beta.18`,
`drizzle-orm 1.0.0-rc.2`, `@types/bun 1.3.13`; upstream raised effect to `beta.74` on 2026-06-02 and
OpenTUI to `0.3.2` on 2026-06-04 — closing the window to 2026-06-02…2026-06-04, inside which the
2026-06-03 commits above are the best blob matches.

---

## 5. Remaining unknowns

1. **The exact snapshot commit is not provable.** Argus's history was squashed and rewritten at
   import, so the checkout carries no upstream SHA. `b6f76e29` is the *best-matching* commit, not a
   recorded pin. The residual 98 modified files leave a ±2-commit ambiguity at the same day. **[UNRESOLVED]**
2. **Whether the 98 modified files are pre-import edits or post-import drift.** Candidates include
   obvious Argus branding (`package.json`, `AGENTS.md`, `src/index.ts`, i18n) and files that look
   like upstream drift or local backports (`specs/effect/facades.md`, `src/tool/question.ts`,
   `sdk/openapi.json`, `tsconfig.json`). A per-file provenance pass was not performed. **[UNRESOLVED]**
3. **Whether the snapshot was taken from `anomalyco/opencode` directly or through an intermediate
   fork/mirror.** All observed markers point to `anomalyco/opencode`, but identical blobs cannot
   distinguish a fork that had no divergent commits. **[UNRESOLVED]**
4. **Which 634 upstream files were dropped and why** (deleted vs. never present in the snapshot).
   **[UNRESOLVED]**
5. **Whether the 445 post-import commits include upstream patches that were re-applied by hand** —
   the rebased history makes this indistinguishable from original Argus work by commit metadata
   alone. **[UNRESOLVED]**

---

## 6. Why the original audit reported no tracked OpenCode source

The prior report is preserved unmodified. Its conclusion was wrong, and it is possible to say
precisely how.

**[VERIFIED] reproduction of the failure.** The prior report's own Appendix command is:

```bash
git ls-files | grep -i opencode || echo "no tracked opencode files"
```

`git ls-files` is **cwd-relative**. Run from the repository root it returns **3,983** matches. Run
from `docs/` — the directory the report was being written into, and therefore a plausible working
directory for that session — it returns **zero matches** and prints the "no tracked opencode files"
fallback. This was reproduced this session:

```
$ cd docs && git ls-files | grep -i opencode
>>> NO MATCHES (reproduces the prior report's claim)
$ cd .. && git ls-files | grep -ic opencode
3983
```

That single untrusted-looking result was then treated as a finding rather than a failed command,
and every later conclusion inherited it.

Contributing causes, each **[VERIFIED]** unless noted:

1. **Wrong working directory / no `git rev-parse --show-toplevel` guard** (above) — the dominant cause.
2. **A mislabeled import commit.** The prior report did surface `5a3ff1b0` and `7cca6009` in its
   `--diff-filter=A -- '*opencode*'` output, but dismissed them as "routine feature commits" because
   their message reads `fix(executor): propagate partial phase status end-to-end`. Those two
   commits **are** the import. Reading commit messages instead of the changed paths produced the
   wrong classification.
3. **The absence of an `upstream` remote and submodule was over-read.** Both absences are real
   (still true today), but they are non-evidence: a squashed copy leaves neither.
4. **Path/casing drift was assumed to be evidence of hallucination.** The report's §0 lists root
   variants and was correct that its session output was unreliable — but it classified the
   *subject* as unverifiable on that basis, rather than re-running ground truth. The repository is
   singular: `Argus-`, remote `Olamzkid2005/Argus-`, directory `Argus-Tui`.
5. **Not a different HEAD or worktree.** All 29 worktrees contain the tree, and HEAD is unchanged
   since the import era in the relevant paths; no checkout in this repository lacks
   `Argus-Tui/packages/opencode`.

**Verdict on §4 of the prior report:** its "uniform class D — not traceable" table and its "Cannot
be established / Not measurable" answers to the three core questions are **withdrawn**. The correct
answers are: built from `anomalyco/opencode` `dev` at approximately `b6f76e29` (version `1.15.13`);
divergence is measurable (98 modified of 5,396 upstream blobs; `packages/core` untouched); benefit
of upgrading is now a real question because upstream has since removed the very package Argus forks.

---

## 7. Corrected upgrade recommendation

**The foundation is a fork of `opencode` 1.15.13 (`dev` @ ~2026-06-03), not an independent
"OpenCode-compatible configuration surface".** The prior recommendation ("retain the current
foundation; there is nothing to upgrade against") was based on a false premise and is withdrawn.
Whatever is decided now must be decided against the real picture:

1. **Record the pin before anything else.** Write the verified baseline
   (`anomalyco/opencode`, `b6f76e29`, version `1.15.13`, imported 2026-06-16 in `5a3ff1b0`) into a
   tracked provenance file. This is the missing artifact the last audit concluded "cannot be
   established" — it can now be established, and it should be written down while it is known.
2. **The upgrade question has changed shape.** Upstream **deleted `packages/opencode` on
   2026-07-21** and the v2 line uses a different layout (`packages/core` + `CHANGELOG.md`, no
   `packages/opencode`, no `STATS.md`; tags now reach `v2.5.1`). There is therefore **no
   like-for-like version to merge**. "Upgrading the foundation" means one of:
   - **(a) Stay on the 1.x line** — cheapest, zero migration risk, but no upstream maintenance of
     this package after 2026-07-21, so security and provider-drift exposure accumulate.
   - **(b) Migrate to the v2 layout** — a re-platforming project, not an upgrade: `packages/core`
     and the CLI boundaries moved, and Argus's 198 `src/argus` modules plus 98 modified files all
     sit on the v1 shape.
   - **(c) Invert the dependency** — move Argus's functionality to a plugin/extension against an
     unmodified upstream, deleting the fork. Highest upfront cost, lowest long-term maintenance,
     and the only option that stops re-pay­ing the divergence tax on every upstream change.
3. **Do not attempt a merge/`git merge upstream` of any kind** until (a)/(b)/(c) is chosen and the
   pin is recorded. The squashed, rewritten history means there is no merge base, and the 2,631
   vendored skill documents plus the `src/argus` tree would make conflicts meaningless rather than
   informative.
4. **If staying (option a) is chosen**, add a tracked upstream remote and pin
   `b6f76e29` — that is a *provenance* action and is safe; it does not require merging. This is the
   only part of the previous report's Phase 2 that remains valid.
5. **Independent of the decision**, three verified exposures are worth scheduling now: `packages/core`
   is untouched upstream but 6+ months stale; the installer still points at
   `api.github.com/repos/anomalyco/opencode/releases/latest`, so a user-initiated upgrade path can
   pull a **v2** artifact into a **v1**-shaped fork; and `Argus-Tui/README.md`/`STATS.md`/`SECURITY.md`
   still present pristine upstream product text alongside the `argus` package identity, which is a
   release-hygiene and attribution (MIT) issue.

---

## 8. Does the original three-phase plan change?

**Yes — Phase 1 is complete, and Phases 2–3 need re-scoping.**

| Original phase | Status after this reconciliation |
|---|---|
| **Phase 1 — Ground-truth re-establishment** (re-run commands, resolve root, confirm whether OpenCode paths are tracked/ignored/vendored) | **Complete.** Root is singular: `/Users/mac/Documents/Argus-`. The tree is **tracked** (3,983 paths), **not ignored**, **not vendored by submodule**. The tree is not "vendored" in the submodule sense — it is an in-repo fork. No further work needed. |
| **Phase 2 — Controlled baseline creation** (add `upstream` remote, write an explicit version pin, change nothing else) | **Partially obsolete, and now optional.** The missing datum is no longer "what version" — it is recorded above. Adding the remote and writing the pin remains valid *if* option (a) is chosen; it is pointless if (b) or (c) is chosen. **Decision needed first.** |
| **Phase 3 — Regression, security, benchmarking** | **Unchanged in intent, now correctly scoped and more urgent.** Its target is the `Argus-Tui` fork, not a hypothetical adapter: run `bun test` in `Argus-Tui/packages/opencode` (the package defines `test`, `test:ci`, `test:httpapi`), review the 98 Argus-modified upstream files for silently patched upstream logic, verify the `postinstall` Playwright script and the `skills/import` pipeline, and confirm the version-pin mismatch noted in §7.5. |

**Net change to the plan:** the previous plan assumed an *unknown* baseline needing discovery; the
actual situation is a *known-but-unrecorded* baseline needing a **decision** (1.x pin vs v2
migration vs plugin inversion). Phase 1 is closed; Phase 2 becomes a decision gate; Phase 3 should
start immediately because the fork is drifting against a package that upstream no longer maintains.

---

## Appendix A — Commands used (read-only, reproducible)

```bash
# identity
pwd; git rev-parse --show-toplevel; git rev-parse HEAD; git rev-parse --abbrev-ref HEAD
git remote -v; git status --short --branch; git rev-list --left-right --count HEAD...origin/master

# tracked tree
git ls-files | grep -ic opencode                      # 3983
git ls-files | grep -c '^Argus-Tui/'                  # 7813
git ls-tree --name-only HEAD:Argus-Tui/packages/opencode
git cat-file -p HEAD:Argus-Tui/packages/opencode/package.json

# provenance
git rev-list --max-parents=0 HEAD                     # 7cca6009 (root)
git rev-list --parents -n 1 5a3ff1b0                  # 5a3ff1b0 <- 7cca6009  (import commit)
git show --name-only --format='' 5a3ff1b0 | grep -c '^Argus-Tui/'   # 5532
git log --format='%an <%ae>' -- Argus-Tui/packages/opencode | sort | uniq -c
git log --diff-filter=A --format='%h %ci %s' -- Argus-Tui/packages/opencode/src/index.ts

# upstream comparison (blob SHA-1 equality)
curl -s 'https://api.github.com/repos/anomalyco/opencode/git/trees/<sha>?recursive=1'
#   ...compared with: git ls-tree -r HEAD -- Argus-Tui
```

## Appendix B — Corrections to the prior report's specific claims

| Prior report claim | Verified reality |
|---|---|
| "no tracked OpenCode source tree" | 3,983 tracked `opencode` paths; 7,813 under `Argus-Tui/` |
| "exact OpenCode provenance cannot be established" | `anomalyco/opencode`, version `1.15.13`, closest commit `b6f76e29` (2026-06-03) |
| "npm/brew/scoop release pin: not measurable" | Upstream version string `1.15.13` is present in the copied `package.json`; Argus renumbered it to `5.0.0` |
| "Independent project with a thin OpenCode compatibility/integration layer" | A controlled-divergence fork: 4,664 upstream files byte-identical, 98 modified, 2,631 third-party skills + 198 Argus modules added |
| "Earliest observable history already presupposes the integration" | Correct observation, wrong inference: the import *is* the second commit and is mislabeled by its message |
| "No import/vendor commit is identifiable" | `5a3ff1b0` — 6,256 files added in one commit, 5,532 of them `Argus-Tui/` |
| "Retain the current foundation; there is nothing to upgrade against" | Withdrawn. Upstream removed `packages/opencode` on 2026-07-21; the fork is now unmaintained upstream and three options must be decided |
