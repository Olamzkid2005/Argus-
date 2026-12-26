# Baseline reproduction: the six pre-existing `test/session/prompt.test.ts` failures

Recorded 2026-12-26 on branch `remediation/programme-2026-12-26`.

## Method

The milestone's only change in `src/session/prompt.ts` is the tool-toggle
permission narrowing. To prove the six failing tests are pre-existing and not
caused by it, the change was stashed and the same six tests were run at
baseline state, then the stash was restored.

```
cd Argus-Tui/packages/opencode
git stash push -- src/session/prompt.ts
ARGUS_PYTHON=/Users/mac/Documents/Argus-/argus-workers/.venv/bin/python3.13 \
  bun test test/session/prompt.test.ts --timeout 90000 \
  -t "failed subtask preserves metadata|cancel propagates from slash command subtask|cancel with queued callers|loop waits while shell runs|shell completion resumes queued|cancel finalizes interrupted bash"
git stash pop
```

## Output (with the milestone change stashed — baseline)

```
(fail) failed subtask preserves metadata on error tool state [2434.25ms]
(fail) cancel propagates from slash command subtask to child session [1327.50ms]
(fail) cancel with queued callers resolves all cleanly [3822.03ms]
(fail) loop waits while shell runs and starts after shell exits [3004.80ms]
(fail) shell completion resumes queued loop callers [3001.08ms]
(fail) cancel finalizes interrupted bash tool output through normal truncation [9119.23ms]
 0 pass
 6 fail
```

The same six fail with the milestone change applied, and no new failures appear
in the file. They are pre-existing on the remediation baseline and are outside
Milestone 1's scope.
