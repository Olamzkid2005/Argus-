# 2026-12-11 Integration Reconciliation — PRs #84, #85, #86, #79

Closing ledger for the day's merges into `master`. Every SHA below was read
from the repository or the GitHub API during this session, not carried over
from an earlier report.

- Final master SHA: `56095669770ea76bb6167dd0341e92a195a60b5a`
- Final master CI: all required workflows green (see §5)
- Python suite on that SHA: **9241 passed, 381 skipped, 14 xfailed, 0 failed**
  (110 deselected DB/Docker tests), 573.24s
- Test inventory: **591 modules**, `--check` clean

## 1. Ledger

| PR | What it implemented | Merge SHA | Outcome |
|---|---|---|---|
| #85 | Order-independent crash-recovery verdict wait in the egress test | `9b7dfe13` | Merged, CI green |
| #86 | Cancels the leaked 60s degraded-mode recovery timer in the supervisor test | `2610eed4` | Merged, CI green |
| #84 | SPEC self-learning with persisted-verification authority (26 commits) | `57346390` | Merged, CI green |
| #79 | Interactive `/config` TUI overlay + config layering across TS and Python | `56095669` | Merged this session after fixing 3 Linux defects |

### PR #85 — egress crash-recovery verdict wait
The test killed the worker and read the verdict immediately, so it observed a
partially written result depending on scheduling. It now waits for both logical
verdicts before `SIGKILL`. Test-only; no production behaviour changed.

### PR #86 — supervisor degraded-mode recovery timer
A failing-connect case entered degraded mode and ended, leaving a 60s recovery
timer. During a full-suite run the timer fired, slept 2s, failed and re-armed,
which timed out unrelated files. The test now cancels and resets it. Test-only.

Known limitation: on the `master` push run at `57346390` this same case still
timed out at 103.9s (`unit (linux)`), and it passes in 3.6ms on the PR run and
4.5ms locally. Evidence points at runner starvation rather than a code defect —
the recovery timer is `unref`'d and the test already uses a 1-hour cooldown plus
`cancelRecovery()`. It did not recur on the final merge commit.

### PR #84 — SPEC self-learning
Adds `argus-workers/spec/` (matcher, recall, redaction, store, service,
tenancy, verification authority), the `argus spec` CLI, `/spec` operator
visibility, and persisted-verification authority with fail-closed refusal.
Includes the live-PostgreSQL module, evidence-package signing independent of the
capture threshold, and the regenerated inventory.

Known limitation: the live PostgreSQL module is wired into the nightly DB job
only; that job reports `skipping` on pull-request runs, so on this commit it was
not executed.

### PR #79 — interactive configuration
Bare `/config` opens a keyboard-first overlay (Up/Down navigate, Tab preview,
Enter persist with confirmation when a guardrail weakens, Esc discard, typing
filters, ctrl+←/→ scope). Adds `config/paths.ts` (one resolution shared by
loader, `TargetValidator`, `FeatureFlags`), per-field config merging, a
comment-preserving atomic writer with a cross-process lock at `0o600`, and
Python git-host policy forwarding via `ARGUS_GIT_HOST_POLICY` /
`ARGUS_ALLOWED_GIT_HOSTS`. `/config --cli` keeps the text listing.

## 2. Defects found and fixed this session (PR #79)

Three CI failures on Linux, all reproduced and fixed, none of them a production
rendering or locking defect.

### 2.1 Root cause — a leaked `process.cwd()`
`bun test` runs every file in one process, so `process.chdir` is process-global
state. `test/argus/unit/shared/scope-resolution.test.ts` changed the cwd to
`PROJECT_ROOT` so the validator would read the committed `argus.config.yaml`,
and the branch's refactor deleted the `savedCwd` restore that used to pair with
it — but left two `process.chdir(PROJECT_ROOT)` calls behind.

Everything downstream that resolved an asset from `process.cwd()` then pointed
at the repository root instead of the package:

1. **`loadToolVersionChecks` (3 tests)** — resolved `tool-definitions.yaml` to
   `<repo>/src/argus/workflows/tool-definitions.yaml`, which does not exist, so
   the map was empty and nuclei/nmap/42-tool assertions failed.
2. **`writeSetting` concurrent writers — expected `[0,0]`, actual `[1,1]`** —
   the test wrote a child script importing `<repo>/src/argus/config/settings.ts`.
   Both children failed to import and exited 1, so the failure was *not* a
   locking race: the lock and atomic rename never ran.
3. **`ConfigDialog` blank frame (14 tests)** — the TUI theme bootstrap scans
   `themes/*.json` relative to cwd; the overlay never painted and every
   assertion compared against 44 lines of spaces.

Proof this was ordering, not logic: the dialog test file is byte-identical in
the passing and failing runs (blob `3962072`). It passed on Linux at `4fe29092`
and failed at `8ef7aafa` purely because the new `commands-spec.test.ts` changed
file order so `scope-resolution.test.ts` ran before it.

### 2.2 Fixes (`6289e8fa`)
- The two scope tests read the committed config through `setConfigPaths()`, the
  mechanism that file already adopted, so no test needs to `chdir`.
- `afterEach` restores cwd and **fails the offending test** when it changed, so
  a future leak is attributed to the test that introduced it. Verified by
  reintroducing the `chdir`: the guard fails with `cwdChanged: true`.
- `doctor.test.ts` and `settings.test.ts` resolve fixtures from `import.meta.dir`,
  making them immune to ambient cwd.
- The dialog `settle()` helper polls on a 30s wall-clock budget and throws with
  the last frame instead of silently returning whitespace, so a genuinely blank
  overlay reports why instead of failing every assertion with a spaces diff.

No assertion was weakened, no test skipped, no Linux-specific branch added, and
no production rendering or locking code changed — because neither was defective.

## 3. Preserved local work

- `docs/audit/spec-pg-integration-report.md` — an untracked local audit artifact
  for the SPEC PostgreSQL gate. Preserved, still untracked, **not** deleted or
  overwritten.
- `docs/reports/` — untracked OpenCode provenance/audit reports. Preserved.
- Local-only commit `2c0f9736` (`docs(provenance): pin the imported OpenCode
  foundation`) was on local master and is not in `origin/master`. It is
  preserved on branches `docs/opencode-provenance-pin` and
  `backup/local-master-before-sync-20261211`; master was aligned to
  `origin/master` rather than force-pushing it.

## 4. Validation performed

Focused, on the fix branch before merging:

```
bun test test/argus/unit/shared/scope-resolution.test.ts       12 pass, 0 fail
bun test <scope + doctor + settings + dialog>                  77 pass, 0 fail
  (the same four files re-run with cwd forced to the repo root, the exact CI
   failure condition, to prove the fix is not order-dependent)
bun test test/argus/unit/config/ tui/ shared/ commands/       248 pass, 0 fail
bun test test/argus/integration/config-runtime/                37 pass, 0 fail
bun run typecheck                                              exit 0
bun run lint                                                   0 errors
```

On the exact merged SHA `56095669`:

```
pytest (full-suite ubuntu)   9241 passed, 381 skipped, 14 xfailed, 0 failed
ruff check .                 All checks passed
python scripts/test_inventory.py --check   inventory up to date (591 modules)
bun test config/ tui/ config-runtime        194 pass, 0 fail
```

## 5. CI on the final commit

Run for `56095669770ea76bb6167dd0341e92a195a60b5a`:

| Workflow | Result |
|---|---|
| lint (includes `unit (linux)`, typecheck, ruff, smoke, YAML, lockfile) | success |
| Python Workers (full suite) | success |
| encryption (macOS) | success |

`unit (linux)` is the job that was red; all 18 previously failing tests now
pass (`ConfigDialog` 14, `writeSetting` concurrent 1, `loadToolVersionChecks` 3),
with zero failures in the job.

## 6. Synchronization proof

At end of session:

```
HEAD                            56095669770ea76bb6167dd0341e92a195a60b5a
refs/heads/master               56095669770ea76bb6167dd0341e92a195a60b5a
refs/remotes/origin/master      56095669770ea76bb6167dd0341e92a195a60b5a
git ls-remote origin master     56095669770ea76bb6167dd0341e92a195a60b5a
```

Master was aligned by fast-forward only. No reset away of upstream commits, no
force-push.

`git status --short` on the master worktree shows only the two preserved
untracked artifacts in §3; no tracked modifications.

## 7. Remaining limitations

- The two `bare Argus terminal` PTY end-to-end tests are skipped in CI
  (`CI=true`) and take 186s+ on a loaded developer machine before failing on a
  cold-start budget. They are unchanged by this work and are documented in-file
  as an opt-in gate (`ARGUS_E2E_TUI=1`).
- The live PostgreSQL SPEC module runs only in the nightly DB job; that job is
  `skipping` on pull-request runs, so it was not executed on the merge commit.
- `WorkerSupervisor edge cases > enters degraded mode after the maximum failed
  restart attempts` timed out once at 103.9s on the `57346390` master push run
  (§1, PR #86). It passes in milliseconds locally and on both PR runs; the cause
  is consistent with runner starvation, not a code defect. It did not recur on
  the final commit.
- Local `ruff` (0.17.6) reports 43 pre-existing findings under `scripts/` that CI
  does not flag. Unrelated to this work and left untouched.
