# 2026-12-12 — Argus branding, Qwen default, recon live test

## Environment

| Item | Value |
| --- | --- |
| Worktree | `.worktrees/subagent-depth-cap` |
| Branch | `feat/subagent-depth-cap` |
| HEAD | `424bfb07` |
| Local config | `opencode.json` (gitignored, no key) |
| Default model | `argus-local-qwen3-8b/qwen3-8b-nothink` |
| Provider under test | `refuseless/deepseek-v4.1-flash-abliterated` |
| Data dir | `~/.local/share/opencode` |
| Session DB | `opencode-local.db` |

## Fixes made during this session

### 1. TUI did not start (launcher error)

Symptom:

```text
Export named 'Fragment' not found in module '.../@opentui/solid/jsx-runtime.d.ts'
```

Cause: the command ran `Argus-Tui/packages/opencode/src/index.ts` from the worktree root. Bun used the root `bunfig.toml`, which has no preload. The Solid JSX preload lives in `packages/opencode/bunfig.toml`:

```toml
preload = ["@opentui/solid/preload"]
```

Fix: run from `Argus-Tui`, or use the Argus entry point, which adds the preload itself.

### 2. Screen showed the OpenCode wordmark

Cause: `bun run dev` starts the upstream entry with `ARGUS_MODE` unset. `home.tsx` picks the logo by that variable:

```tsx
<Logo shape={process.env.ARGUS_MODE === "1" ? argusLogo : opencodeLogo} idle />
```

Fix: start the Argus entry:

```bash
cd /Users/mac/Documents/Argus-/.worktrees/subagent-depth-cap
bun Argus-Tui/packages/opencode/bin/argus
```

This runs `src/argus/index.ts`, which calls `launchTui` and sets `ARGUS_MODE=1` and `OPENCODE_ROUTE=home` for the child.

### 3. Qwen was not the default model

Cause: the worktree config had no `model` key, so the TUI used its own fallback.

Fix: added one key to the gitignored `opencode.json`:

```json
"model": "argus-local-qwen3-8b/qwen3-8b-nothink"
```

Checked with `argus models refuseless` (exit 0). The local provider lists `argus-local-qwen3-8b/qwen3-8b-nothink`.

## Live recon run

Prompt: `perform recon on www.vulnbank.org`

| Item | Value |
| --- | --- |
| Parent session | `ses_d98985e00ffe8WD6KxNMe501pb` |
| Child session | `ses_d9896ad17ffebn23oIxvn2Q6aW` |
| Parent model | `refuseless/deepseek-v4.1-flash-abliterated` |
| Child agent | `explore` |
| Child model | `refuseless/deepseek-v4.1-flash-abliterated` |
| Start | 2026-12-12 00:21:12 local |

### Tool status in the parent session

| Tool | Status |
| --- | --- |
| httpx | completed |
| whatweb | completed |
| amass | completed |
| subfinder | completed |
| katana | completed |
| wafw00f | completed |
| webfetch | completed |
| task (summarize katana output) | running |

No tool part in either session has status `error`.

### What the screen showed

The UI stopped after the `subfinder` call. The database shows more work after that point: `wafw00f`, `katana`, `webfetch`, then a `task` call that delegates the katana output summary to an `explore` subagent.

The child session ran `bash` tools to inspect JS bundles and form actions. Its last recorded part is a reasoning step at 00:22:24. The parent `task` part is still `running` because the TUI closed while the subagent worked. This is a stale state, not a recorded error.

### Observation

- The provider works: both parent and child messages show `refuseless/deepseek-v4.1-flash-abliterated`.
- The screenshot is a mid-run view. It is not a failure of `subfinder`.
- A `task` part can remain `running` after the app stops. Check whether reopening the session resumes it or leaves it pending.

## Open items

1. Re-run recon with a bounded `katana` output (depth and duration) to see the `task` step complete.
2. Confirm what happens to a `running` task part when the session is reopened.
3. Rotate the Refuseless key that was pasted in chat on 2026-12-12. Do not record the value here.
4. Verify the TUI footer shows the Qwen model after a restart. Not yet checked.

## Safety notes

- No API key value is stored in the config or in this document.
- Only local listing and database reads were used for this record.
- Keep the worktree config local. It is ignored by Git.
