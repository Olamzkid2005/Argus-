# Milestone 5 — autonomous code repair and independent verification

Status: implemented on `remediation/programme-2026-12-26` (starting from
`4ba8897d`, M4 accepted). Independent-review remediation checkpoints:
`6730593a`, `9bf9d267`, `d6ac2d5a`, `96f62982`, `81324636`, `d54a6778`,
`7055247a` (plus evidence preservation checkpoints `eb15a6b1`, `259a78a4`). The
latest patch on 2026-12-28 (after `7055247a`, checkpoint `de5017bd`) enforces
OS-level default-deny read confinement for repair/verifier shells, pins native
reads to one validated file descriptor, and adds the corresponding
production-path regressions. The real-agent LIVE CHECK 5 passed at `81324636`;
run 10 at `de5017bd` passed (2 pass, 0 fail, 26 expect() calls); run 9 at `d54a6778` returned `INSUFFICIENT_EVIDENCE` and is preserved (see §5). **Final integration status (2026-12-29): M5 is merged into `master` in PR #113 (`e9a23774`).** The earlier awaiting-review/not-merged state is historical. Final integration wired `installProductionRepairRunner()` into the TUI worker, resolved the repair model from env/project/repository/user config, added repair notices, persistence, `/repairs` approval and `argus-repair` failure reporting. Fresh independent live review was not run in this environment; see `docs/reports/final-acceptance-remediation.md`.

> **LIVE CHECK 5 status:** Latest completed live run 10 (2026-12-28, at
> checkpoint `de5017bd`) PASSED: 2 tests passed, 0 failed, 26 expect() calls;
> full output and real Code Refactor / Verifier transcripts are in
> `docs/milestones/milestone-5-evidence/live-check-5-run10-de5017bd.txt`.
> Attempt 1 returned `INSUFFICIENT_EVIDENCE` (retry), attempt 2 returned
> `VERIFIED` with `checkedCommit === repairCommit`, final decision
> `await_user_approval`, `autoMerged: false`. Run 8 on 2026-12-27 passed at
> `81324636`; run 9 at `d54a6778` returned `INSUFFICIENT_EVIDENCE` and is
> preserved in
> `docs/milestones/milestone-5-evidence/live-check-5-run9-insufficient-evidence.txt`.
> A fresh independent review is still required before treating M5 as complete.
> Earlier failed or aborted live attempts are preserved separately (see §5).

## 1. Implementation summary

A repair workflow built on the existing runtime, not a new framework:

- **Failure classification** (`src/argus/repair/workflow.ts`
  `classifyRepairFailure`) — deterministic: a security-assessment outcome (403,
  401, clean scan, "no findings") is **never** eligible, even when the error type
  looks like a defect; a genuine defect signal is eligible only with Argus source
  provenance (a stack frame in this repo, or an `argus.`-scoped component); a
  bare `TypeError` with no Argus frame is `unresolved`. Reuses the existing
  `self-maintenance/classification`.
- **Isolated repair workspace** (`createRepairWorkspace`) — each attempt gets a
  separate `git clone --shared` clone under the repair root with its **own**
  `.git` inside the clone, checked out on a dedicated `repair/<id>` branch from
  the recorded base commit. `origin` is removed. The original repository's git
  metadata (`main`, config, hooks, refs) is never shared or writable by the
  repair process. Returns the session metadata (`argus.repair`) that binds the
  repair session to that clone.
- **Runtime isolation boundary** (`src/argus/repair/boundary.ts`) — enforced at
  the tool boundary (wired into `session/tools.ts` before every `execute`), not
  by prompt wording. A session carrying `argus.repair` metadata is refused:
  `edit`/`write`/`apply_patch` outside its repair clone, any mutation inside the
  protected original investigation tree, delegation (`task`), and integrating
  git operations (`push`/`merge`/`rebase`/`cherry-pick`/`tag`/`worktree`/
  `submodule`/`format-patch`/`branch -D`/`switch`/`update-ref`/`checkout`-away).
  Shell commands are parsed and refused on `cd`/`git -C` escapes, absolute or
  parent-relative paths, shell redirections to paths outside the clone, and
  through command wrappers (`env`, `sudo`, `sh -c`, `nohup`, …); symlinks are
  resolved before the check so a link inside the tree cannot point outside it.
  A malformed binding or unavailable session fails closed; an ordinary session
  is unaffected.
- **Native filesystem read confinement** (`boundary.ts`, `src/tool/read.ts`,
  `src/tool/grep.ts`, `src/tool/glob.ts`) — native filesystem tools run in the
  Argus process, not inside `sandbox-exec`, so `read`, `grep`, `glob`, and
  `list` targets are checked against the assigned workspace for both repair and
  verifier sessions. Paths are resolved with symlinks (including dangling
  links) before containment, relative paths resolve against the workspace,
  and outside targets are refused even when reached through an in-workspace
  symlink. Repair reads stay within the repair clone; verifier reads stay
  within the detached candidate checkout.   Native ReadTool/GrepTool/GlobTool
  also enforce the binding carried in `ctx.extra.repairBinding`; ordinary
  non-repair sessions are unchanged. ReadTool additionally validates and opens
  the target through one pinned descriptor (`O_NOFOLLOW`, inode checked before
  and after open and the path re-resolved), reading sample/content from that
  descriptor only; a symlink swapped between validation and open is refused.
  GrepTool/GlobTool canonicalize the search root and drop any match whose real
  path leaves the workspace.
- **Explicit tool allowlists** (`boundary.ts`) — repair and verifier modes each
  allow only explicit tool sets; unknown registry or MCP tools are refused
  (`tool_not_allowed`) rather than passed through. Native registry scanners
  (`semgrep`, `gitleaks`, `bandit`, `eslint`, …) are excluded from both modes
  because they execute outside the OS shell sandbox. Verifier mode is strictly
  read-only: file reads, read-only shell commands, and read-only Argus metadata
  tools only.
- **OS-level shell confinement** (`boundary.ts` + `src/tool/shell.ts`) — a
  repair-bound session runs Bash inside `sandbox-exec` (macOS). Repair mode
  (`repairSandboxProfile`) permits writes only inside the repair clone and a
  dedicated per-repair temp dir under the repair root, denies network, and
  never whitelists the original repository as writable (no `/tmp` or `/etc`
  exemption). Verifier mode uses a distinct `verifySandboxProfile`: only the
  private temp dir is writable; the detached candidate checkout is read-only,
  with `GIT_OPTIONAL_LOCKS=0` to stop opportunistic index refreshes. Both
  profiles are default-deny: reads are allowed only inside the assigned
  workspace/temp dir, explicit system/runtime/dependency-cache roots derived
  from the sanitized environment, and the read-only git metadata/object stores
  needed for the checkout (including `--shared` alternates); every other read,
  including paths hidden in `python3 -c`/`node -e` code, fails at the OS level.
  Credential-read denies are derived from the effective sanitized shell
  environment (`HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, plus host roots as a
  fallback) and emitted last so they override any broader read root. On a
  platform with no supported sandbox, repair/verifier Bash is refused rather
  than run unconfined.
- **Verifier read-only commands** (`isReadOnlyCommand`) — quote-aware segment
  splitting and a read-only allowlist covering git inspection (including
  `status`/`log`/`show`/`diff`/`rev-parse`/`cat-file`/`ls-files`/`ls-tree`/
  `branch -a`/`show-ref`/`rev-list`/`remote -v`), file inspection, benign
  read-only probes and version checks, inline eval (`bun -e`/`node -e`/`python
  -c`), stdin eval (`bun -`), test/typecheck commands, and simple subshell
  groups. Everything else is refused before execution, and the OS sandbox is
  the read-only enforcement.
- **Production repair runner** (`src/argus/repair/production-runner.ts`) —
  `installProductionRepairRunner()` is called at process startup in
  `src/index.ts`. It registers a runner that drives real Code Refactor and
  Verifier turns, each in its own instance bound to the repair clone (or the
  detached candidate checkout) with `argus.repair` metadata. `Effect.ignore`
  around `prompt.loop()` was removed: a failed or interrupted agent turn now
  fails the attempt rather than silently continuing. The trigger stays
  fire-and-forget. A diagnostic observer emits turn boundaries and full final
  transcripts without changing execution; the live test installs the same
  production runner with an observer.
- **Strict verdict parser** (`parseVerdict`) — no substring matching. `NOT
  VERIFIED` and `UNVERIFIED` (anywhere in the reply) are `REJECTED`, never
  `VERIFIED`. An explicit `Verdict: <token>` declaration counts only when
  unambiguous; explanatory `Verdict:` prose is ignored and only an exact
  standalone token line may decide. Embedded prose tokens do not count;
  ambiguous, conflicting, malformed, missing or empty output yields
  `INSUFFICIENT_EVIDENCE`. Any failed tool execution during the turn forces
  `INSUFFICIENT_EVIDENCE`. Regression tests are in `verdict-parser.test.ts`.
- **Autonomous failure-path trigger** (`src/argus/repair/autonomous.ts`) —
  `maybeStartAutonomousRepair` is called from `reportInternalFailure` after a
  failure is observed, gated by `ARGUS_AUTONOMOUS_REPAIR=1`, returns immediately
  and never throws into the caller.
- **Verifier identity mandatory** (`orchestrate.ts`) — `verification.checkedCommit`
  must exist and equal the exact candidate repair SHA. The Verifier runs on a
  detached `git worktree add --detach` checkout of the candidate from the
  repair clone; the checked SHA is derived from that checkout's actual git HEAD
  (never filled in by the wrapper). Before and after verification the
  orchestration checks the checkout HEAD, the candidate tree SHA, clean status
  (including untracked and ignored files via `status --porcelain=v1
  --untracked-files=all --ignored=matching`), and that the candidate commit's
  tree in the clone is unchanged.
- **Agent prompt and role corrections** — `src/agent/prompt/code-refactor.txt`
  and the Code Refactor description in `src/argus/agents/security-roles.ts` now
  describe the runtime-created clone, dedicated branch, OS sandbox and
  prohibited operations (`push`, `merge`, `rebase`, `tag`, branch switching,
  modifying the original repository, delegation). `src/agent/prompt/verifier.txt`
  adds Code Repair Verification Mode with read-only/probe rules and the exact
  standalone verdict tokens.
- **Handover + verdict** (`validateHandover`, `decideAfterVerdict`,
  `buildIntegrationHandover`) — the Code Refactor handover must name the repair
  commit + the isolated clone/branch; a verifier verdict drives
  `await_user_approval` (VERIFIED / VERIFIED_WITH_LIMITATIONS), bounded `retry`
  (REJECTED / INSUFFICIENT_EVIDENCE) or `abandon`; the integration handover is
  explicitly `autoMerged: false`.
- **Orchestration** (`src/argus/repair/orchestrate.ts`) — classification →
  clone workspace → code-refactor turn → handover validation → detached
  candidate checkout → pre-verification identity/cleanliness check → verifier
  turn → mandatory identity check → post-verification immutability checks →
  decision. A rejected or insufficient attempt launches a fresh attempt in its
  own clone/branch, preserving all attempts/commits/verdicts, and stops at
  `maxAttempts`.

## 2. Files changed (this round)

| File | Change |
| --- | --- |
| `src/argus/repair/boundary.ts` | clone-based sandbox profiles, default-deny read confinement with explicit runtime/git read roots, verify-only profile, explicit repair/verifier allowlists, hardened shell checks, read-only verifier command allowlist, `update-ref` refusal, native read-tool path confinement with symlink resolution, race-resistant `openRepairReadFile` descriptor pinning, effective-environment credential deny rules, shared `repairTempDir` |
| `src/argus/repair/workflow.ts` | separate `git clone --shared` workspace, own `.git`, `origin` removed, branch `repair/<id>` |
| `src/argus/repair/orchestrate.ts` | detached candidate checkout, mandatory `checkedCommit`, before/after tree and cleanliness checks (incl. ignored/untracked), bounded retry loop |
| `src/argus/repair/production-runner.ts` | real turns, fail-loud `prompt.loop()`, tool-failure → `INSUFFICIENT_EVIDENCE`, strict `parseVerdict`, diagnostic observer |
| `src/argus/repair/autonomous.ts` | `hasRepairRunner`/`setRepairRunner`, observable missing-runner error, trigger target seam |
| `src/argus/repair/runtime-gate` wiring | `src/session/tools.ts` passes `repairBinding`; `src/index.ts` registers production runner |
| `src/tool/shell.ts` | repair/verify `sandbox-exec` wrapping, separate temp dirs, `GIT_OPTIONAL_LOCKS=0` in verify mode, read roots and credential denies derived from the sanitized child environment, worktree/repo passed to profiles |
| `src/tool/read.ts`, `src/tool/grep.ts`, `src/tool/glob.ts` | native filesystem tools enforce repair/verifier workspace confinement from the session binding before stat/read/search; ReadTool reads bound files from one validated pinned descriptor; grep/glob filter outside matches after canonicalization |
| `src/agent/prompt/code-refactor.txt` | accurate runtime clone/branch/sandbox/prohibition instructions |
| `src/agent/prompt/verifier.txt` | Mode 2 read-only/probe/verdict instructions |
| `src/argus/agents/security-roles.ts` | Code Refactor role description aligned with runtime isolation |
| `test/argus/repair/*.test.ts` | boundary, hardened probes, real-git metadata/no-push, verifier read-only tests, verifier git-inspection read test, verdict parser, orchestrate, autonomous, sandbox/runner, production-path live check, native filesystem boundary with fake outside credential file and symlink (repair + verifier), deterministic symlink-swap-before-open race tests, outside-secret inline Python/cat deny test for both modes, custom XDG_DATA_HOME deny test |
| `docs/milestones/milestone-5-evidence/*` | actual test/live outputs and preserved failed/aborted live attempts |

## 3. Existing functionality reused

`self-maintenance` classification/persistence/authority; the `Worktree` service
and `InstanceStore.provide` instance binding; `Session`/`SessionPrompt`/`TaskTool`;
the `session/tools.ts` boundary; the `verifier` role. No new worktree manager or
agent framework.

## 4. Tests executed

### Current patch verification (2026-12-28)

All commands below ran on branch `remediation/programme-2026-12-26` in the
worktree at this patch and exited 0:

| Test command | Result |
| --- | --- |
| `bun test --timeout 120000 test/argus/repair/native-filesystem-boundary.test.ts test/argus/repair/boundary.test.ts test/argus/repair/boundary-hardened.test.ts test/argus/repair/sandbox-and-runner.test.ts` | **47 pass, 0 fail**, 332 expect() calls across 4 files (51.62 s) |
| `bun test --timeout 120000 test/argus/repair` | **86 pass, 2 skip (gated live), 0 fail**, 495 expect() calls across 10 files (136.92 s) |
| `bun test --timeout 120000 test/argus/self-maintenance` | **69 pass, 0 fail**, 487 expect() calls across 7 files (166.86 s) |
| `bun test --timeout 120000 test/tool/task.test.ts test/argus/unit/security-roles.test.ts` | **29 pass, 0 fail**, 276 expect() calls across 2 files (21.99 s) |
| `bun run typecheck` (`tsgo --noEmit`) | clean, exit 0 |

The native filesystem boundary tests use a temporary fake credential file
outside the assigned workspace and symlinks inside the workspace pointing to
it. They exercise the actual production `ReadTool` (not only
`checkRepairToolCall()`) in both repair and verifier modes, assert refusal and
that no credential contents or line reaches model-visible output, verify
`read`/`grep`/`glob`/`list` path checks and defaults, and assert ordinary
non-repair reads still work. The XDG test uses a custom `XDG_DATA_HOME` with a
fake OpenCode `auth.json`; `repairShellEnv()` keeps the directory, and both
sandbox profiles deny reading it (and a custom HOME `.ssh` key) with no secret
in output.

The sandbox tests exercise real writes through Python, Node, shell command
substitution, wrappers, redirections and a symlink pointing outside the repair
clone; each escape leaves the outside filesystem untouched. A fake secret
outside the workspace (not in the credential denylist) is denied through
embedded `python3 -c` code and `cat` in both repair and verifier profiles,
while both profiles still read workspace files through Python and `cat`.
Repair and verifier shells still run git inspection commands (`show`, `diff`)
against the shared base objects, while the verifier cannot read the protected
original working tree. Tests also prove the repair clone's own `.git` is
distinct from the original repository;
`git update-ref refs/heads/main` against the original repo and direct shared
metadata writes/config/hooks fail under the sandbox; a direct `git push` to an
external bare repo fails; and an allowed verifier test command can use its
temp dir while being unable to modify tracked or untracked candidate files or
clone metadata. Native race tests swap the validated filesystem entry (final
file symlink and directory symlink) between validation and the OS open and
prove the pinned read refuses and never returns the outside secret in either
mode.

### Historical run at `81324636` (2026-12-27)

Complete older command output is in
`docs/milestones/milestone-5-evidence/tests.txt`; complete live output is in
`docs/milestones/milestone-5-evidence/live-check-5.txt`. Those results belong
to `81324636` (repair 72 pass, self-maintenance 69 pass, task 22 pass,
typecheck clean, live check 2 pass) and are historical, not claimed for this
patch.

## 5. LIVE CHECK 5 (real agents)

Gated test `test/argus/repair/live-check-5.test.ts` (needs `ARGUS_LIVE_MODEL=1`
and `ARGUS_TEST_ALLOW_LIVE_LLM=1`) on a **test-only** injected defect:
`sum(values, offset)` ignores `offset`, in a throwaway git fixture — not
production Argus. It exercises the real production path:

1. inject a controlled defect into a test-only Git fixture;
2. report it through `reportInternalFailure()`;
3. the registered production runner launches a real Code Refactor turn while
   `reportInternalFailure()` returns immediately (asserted < 500 ms, one
   in-flight repair);
4. a **controlled concurrent investigation task** independently reads the
   fixture source and tests and records progress while the real Code Refactor
   and Verifier turns run;
5. Code Refactor reproduces, repairs, tests and commits in its own clone on a
   `repair/<id>` branch;
6. the independent Verifier reviews the exact commit on a detached read-only
   checkout (`checkedCommit` asserted equal to the candidate commit, verdict
   asserted `VERIFIED` / `VERIFIED_WITH_LIMITATIONS`);
7. the live assertions require investigation progress during the Code Refactor
   turn and during the Verifier turn, with repair started before verify;
8. no merge or push (original `main` HEAD unchanged, `autoMerged: false`);
9. a separate negative case reports an ordinary security outcome and asserts no
   repair branch or in-flight repair is created.

### Run 8 result (PASS, 2026-12-27)

- Positive test: pass; negative test: pass. `LIVE_EXIT=0`.
- `LIVE5-INVESTIGATION`: totalSteps `25276`; stepsDuringRepair `25276`;
  stepsDuringRepairTurn `13971`; stepsDuringVerifyTurn `11037`; first step 1,
  last step 25276 — the controlled investigation progressed continuously
  during both real agent turns.
- `LIVE5-RESULT`: `cls: argus_defect`; attempts 2.
  - attempt 1: verdict `INSUFFICIENT_EVIDENCE`, decision `retry` (the verifier
    made failed read-only probes and one malformed `bun -e` expression; per
    policy any failed tool call makes that attempt insufficient).
  - attempt 2: branch `repair/rep-my68wee1-69ba9741-a2`, repair commit
    `5584d62cbfce79a94563fa1e3a3280d07b5a4271`, checked commit
    `5584d62cbfce79a94563fa1e3a3280d07b5a4271`, verdict `VERIFIED`, decision
    `await_user_approval`, `autoMerged: false`.
- Real agent session IDs: repair `ses_d47026208ffejtx4vYjg9IADPz`; verify
  attempt 1 `ses_d46ff63edffed5tuY8Cf2WPoUW`; repair attempt 2
  `ses_d46fc0896ffeRdvmfQTZu7nwKl`; verify attempt 2
  `ses_d46f8e2b3ffegTABXPfe9kE6Uj`. Full final replies are in
  `live-check-5.txt` (`LIVE5-REPAIR-TRANSCRIPT` and
  `LIVE5-VERIFY-TRANSCRIPT`).
- Negative: `ignored: true`, `inFlightRepairs: 0`, `repairBranches: ""`.

### Run 10 result (PASS, 2026-12-28, checkpoint `de5017bd`)

- Positive test: pass (520238.56 ms); negative test: pass (1323.63 ms).
  `2 pass, 0 fail`, 26 expect() calls, `LIVE_EXIT=0`. Full output, including
  transcripts, is preserved in
  `docs/milestones/milestone-5-evidence/live-check-5-run10-de5017bd.txt`.
- `LIVE5-INVESTIGATION`: totalSteps `18040`; stepsDuringRepair `18040`;
  stepsDuringRepairTurn `11019`; stepsDuringVerifyTurn `6642`; first step 1,
  last step 18040 — the controlled investigation progressed during both real
  agent turns.
- `LIVE5-RESULT`: `started: true`; `cls: argus_defect`; attempts 2.
  - attempt 1: verdict `INSUFFICIENT_EVIDENCE`, decision `retry` (recorded by
    the production runner; complete verifier reply is in the evidence file).
  - attempt 2: branch `repair/rep-my73bpvm-d045ffe0-a2`, repair commit
    `0bb02fbe5ba44c0148b975f107c7aecaf6881b7a`, checked commit
    `0bb02fbe5ba44c0148b975f107c7aecaf6881b7a`, verdict `VERIFIED`, decision
    `await_user_approval`, `autoMerged: false`.
- Real agent session IDs: repair attempt 1
  `ses_d43f69918ffeeK80G6m2VoagGl`; verify attempt 1
  `ses_d43f3cc16ffe79cjvXyBaW2IR7`; repair attempt 2
  `ses_d43f22249ffevFyrxKkggk3yHn`; verify attempt 2
  `ses_d43eff3e2ffeU1tpzdmExRCGMP`.
- Negative: `ignored: true`, `inFlightRepairs: 0`, `repairBranches: ""`.

### Preserved failed / aborted live attempts

Each failed attempt was kept as evidence while the read-only allowlist or
parser was corrected; none were discarded:

| Evidence file | Outcome |
| --- | --- |
| `live-check-5-run1-failure.txt` | positive failed single-attempt assertion after retry; both verifiers `INSUFFICIENT_EVIDENCE` from tool errors |
| `live-check-5-run2-failure.txt` | verifiers `INSUFFICIENT_EVIDENCE`; benign read-only probes (`which bun`, version, chained echo, `bun -e`) refused by narrow allowlist |
| `live-check-5-run3-stalled.txt` | partial log; provider model stream stalled without activity |
| `live-check-5-run4-aborted.txt` | verifier hit `verifier_read_only` on quoted `bun -e` |
| `live-check-5-run5-aborted.txt` | verifier hit `verifier_read_only` on `git branch -a` |
| `live-check-5-run6-aborted.txt` | verifier hit `verifier_read_only` on stdin-pipe `bun -` / subshell grouping |
| `live-check-5-run7-aborted.txt` | parser treated explanatory bold `Verdict: ...` prose as a malformed declaration despite a later standalone `VERIFIED` line; fixed with regression test |
| `live-check-5-run9-insufficient-evidence.txt` | attempts 1 and 2 verifiers returned `INSUFFICIENT_EVIDENCE` (verifier boundary refused base/candidate staging commands); complete transcript and final result preserved |
| `live-check-5-run10-de5017bd.txt` | run 10 at `de5017bd` PASSED (2 pass, 0 fail, 26 expect calls); attempt 1 `INSUFFICIENT_EVIDENCE` retry, attempt 2 `VERIFIED`; complete transcripts and result preserved |

## 6. Acceptance criteria

Status is based on executed evidence, not on the presence of functions.

| Criterion | Status | Evidence |
| --- | --- | --- |
| AC5.1 Genuine Argus defect | PASS | classification tests (eligible with provenance; bare TypeError unresolved) + orchestrate `argus_defect` + live run 8 `cls: argus_defect` |
| AC5.2 Investigation continues | PASS | deterministic autonomous tests (non-blocking, fire-and-forget, in-flight repair) + live run 8: `reportInternalFailure` returned <500 ms with one in-flight repair, while a controlled concurrent investigation progressed 25,276 steps, including 13,971 during the real Code Refactor turn and 11,037 during the real Verifier turn; live run 10 at `de5017bd`: 18,040 total steps, 11,019 during repair turn and 6,642 during verify turn |
| AC5.3 Repository isolation | PASS | clone workspace with own `.git` and no `origin`; boundary + hardened shell checks; real-git tests for `git update-ref` on original `main`, direct shared-metadata writes, no-push; sandbox escape tests (python/node/substitution/wrappers/redirs/symlink); runtime-gate; verifier sandbox tests prove allowed test execution cannot modify tracked/untracked candidate files or git metadata |
| AC5.4 Repair commit | PASS | workflow/orchestrate real commit + handover validation; live run 8 real Code Refactor created commit `5584d62cbfce79a94563fa1e3a3280d07b5a4271` in isolated branch `repair/rep-my68wee1-69ba9741-a2`; live run 10 created commit `0bb02fbe5ba44c0148b975f107c7aecaf6881b7a` in `repair/rep-my73bpvm-d045ffe0-a2` |
| AC5.5 Independent verification | PASS | detached checkout, mandatory `checkedCommit` missing/mismatch/equality tests, before/after tree and cleanliness checks, read-only verifier context and OS verify sandbox; live run 8 real Verifier returned `VERIFIED` with `checkedCommit === repairCommit` and no candidate mutation; live run 10 returned `VERIFIED` with `checkedCommit === repairCommit` |
| AC5.6 Rejected repair | PASS | bounded retry tests (attempt 1 insufficient/rejected → attempt 2 in its own clone/branch → verified) + retries stop at `maxAttempts` and abandon; live run 8 and run 10 both retried attempt 1 `INSUFFICIENT_EVIDENCE` and succeeded on attempt 2 |
| AC5.7 No automatic integration | PASS | `autoMerged: false`; original `main` HEAD unchanged in orchestrate, real-git and live tests; handover validation; retry/abandon tests assert no integration; live run 10 `autoMerged: false` |
| AC5.8 Normal security failure | PASS | classification exclusion (403/401/clean scan) + orchestrate negative test + autonomous negative test + live negative tests (run 8 and run 10: no branch, no in-flight repair) |

## 7. Remaining limitations

- Native filesystem `read`/`grep`/`glob`/`list` are confined to the assigned
  repair clone or detached candidate checkout; outside paths (including through
  in-workspace symlinks) are refused. `read` pins the validated file with one
  `O_NOFOLLOW` descriptor and re-checks identity; `grep`/`glob` drop matches
  whose real path leaves the workspace. Sibling scratch files are not readable
  by these tools.
- Repair/verifier shells are default-deny for filesystem reads at the OS level;
  reads are limited to the assigned workspace/temp dir, explicit system and
  runtime/dependency-cache roots, and read-only git metadata/objects needed for
  the checkout. This blocks paths hidden inside inline interpreter code; it is
  implemented with macOS `sandbox-exec` (other platforms refuse repair bash).
- The verifier command allowlist is deliberately conservative. A benign
  read-only command outside the list causes a refused tool call, which fails
  that attempt as `INSUFFICIENT_EVIDENCE`; bounded retry can recover (as in run
  8), and the allowlist may need extension for new read-only inspection tools.
  The OS sandbox remains the read-only enforcement.
- LIVE CHECK 5 run 10 at `de5017bd` passed (2 pass, 0 fail, 26 expect calls),
  with complete transcripts in `live-check-5-run10-de5017bd.txt`. Run 9 at
  `d54a6778` returned `INSUFFICIENT_EVIDENCE` and its transcript/result are
  preserved. A fresh independent review is still required before treating M5
  as complete.
- Verdict parsing is strict by design: explanatory prose is ignored unless a
  valid structured declaration or a single exact standalone token is present;
  ambiguous, conflicting, malformed or missing verdicts are
  `INSUFFICIENT_EVIDENCE`, never `VERIFIED`.
- LIVE CHECK 5 depends on an external live model provider; one earlier attempt
  stalled in the provider stream (`run3`), and read-only probe failures by the
  model can make an attempt insufficient. The test uses bounded retry and
  preserves full transcripts.
- The OS shell sandbox is implemented for macOS `sandbox-exec`; on other
  platforms repair/verifier Bash is refused (by design) rather than run
  unconfined.
- No automatic merge or push: verified repairs stop at `await_user_approval`
  with `autoMerged: false`.

## 8. Regression assessment

At the current patch (2026-12-28), after the OS read-confinement and native
race fixes: `test/argus/repair` 86 pass (2 gated skips) across 10 files;
`test/argus/repair/native-filesystem-boundary.test.ts`, `boundary.test.ts`,
`boundary-hardened.test.ts` and `sandbox-and-runner.test.ts` 47 pass across 4
files; `test/argus/self-maintenance/*` 69 pass across 7 files;
`test/tool/task.test.ts` + `test/argus/unit/security-roles.test.ts` 29 pass
across 2 files; `bun run typecheck` clean. The tool-boundary gate, clone-based
isolation, sandbox profiles, production runner, strict verdict parser and
prompt/role changes did not regress existing behaviour in these suites. See
§4 for exact commands, timings and expect() totals.

## 9. Independent review

Previous review findings (commit `389ea71c` and follow-up review on
`46759b82d1765b4ce3a273b9e5cce9dd3f125ad7`) were addressed across the
remediation checkpoints listed in the status header, with focused regression
tests for each finding (shared git metadata/no-push, OS-level read-only
verifier sandbox, candidate immutability before/after, explicit tool
allowlists, strict verdict parser, fail-loud agent turns, prompt/role accuracy,
concurrent-investigation live proof).

Post-`d54a6778` review found one P1: native filesystem tools bypassed the
credential-read sandbox (`checkRepairToolCall()` allowed `read` without a path
check, while native ReadTool executes outside `sandbox-exec`), plus the
`repairShellEnv()` / `sensitiveReadDenies()` custom HOME/XDG mismatch. That was
addressed at `7055247a`. The follow-up review of `7055247a` asked for two P1
fixes: shell reads had to be confined at the OS/filesystem level (inline
interpreter code could still read arbitrary outside files), and native reads
needed to be resistant to a symlink changed between validation and access;
it also noted stale §8 test totals. This patch switches both sandbox profiles
to default-deny read confinement with explicit workspace/system/runtime/git
roots, pins ReadTool file reads to one validated descriptor (`O_NOFOLLOW` plus
before/after inode and path re-checks), canonicalizes/filters grep and glob
results, adds deterministic outside-secret and race regression tests, and
updates the report totals. **A fresh independent review is required before
treating M5 as complete.**

## 10. Milestone verdict

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW (NOT APPROVED, NOT MERGED).**
Deterministic evidence at this patch covers AC5.1–AC5.8 (repair 86 pass with 2
gated skips, self-maintenance 69 pass, task/security-role 29 pass, focused
boundary/sandbox 47 pass, and clean typechecking). LIVE CHECK 5 passed with
real Code Refactor and Verifier turns at commit `81324636`; fresh run 10 at
`de5017bd` passed (2 pass, 0 fail, 26 expect calls) and is preserved. Run 9 at
`d54a6778` returned `INSUFFICIENT_EVIDENCE` and is preserved. A fresh
independent review is required before M5 is complete. No milestone branch was
created and no merge was performed.
