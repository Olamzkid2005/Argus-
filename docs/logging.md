# Logging

Everything Argus does is written to a log file. This page says where the files
live, what is in them, and how to raise or lower the noise.

## Where the logs are

| Path | What it holds |
| --- | --- |
| `~/.local/share/opencode/log/dev.log` | The current run: TUI, server worker, Argus planner/approval/browser, Python worker stderr, captured `console.*` |
| `~/.local/share/opencode/log/dev.log.1` | The **previous** run, kept on purpose |
| `~/.local/share/opencode/log/crash-<timestamp>.log` | Crash report: error, stack, and the last 400 log lines |
| `~/.local/share/opencode/log/<timestamp>.log` | Non-dev (installed/packaged) runs. The newest 10 are kept |

`ARGUS_LOG_FILE` (also exported as `OPENCODE_LOG_FILE`) points at the active
file for the current process.

On a dev checkout the log is `dev.log`. Each launch **rotates** it to
`dev.log.1` instead of truncating it: a run that dies is the run you need to
read, and the old behaviour destroyed it on the next start.

## What is logged

- **TUI**: session opens (including which subagent and its parent), route
  changes, permission prompts, render fatals, uncaught exceptions, unhandled
  rejections.
- **Server worker**: tool execution, provider calls, MCP startup and failures,
  LSP, storage, background jobs.
- **Argus layer**: assessment phases (start, finish, status, findings,
  duration), approval gate decisions, planner decisions, browser verifier
  runs (start, pass/fail, failing step, duration), spec CLI calls, worker
  spawn/exit.
- **Python worker**: its stderr is streamed into the log line by line as it
  happens, under `service=worker`. Planner output, gate decisions, tool traces
  and tracebacks are all in there.
- **Captured console**: `console.log/info/warn/error/trace` and
  `process.stderr.write` from anywhere in the TUI process are captured as
  `service=console` with `channel=console|stderr`. They are **not** printed to
  the terminal — a stray line shifts every frame of a full-screen TUI.

Each line is `LEVEL ISO8601 +<ms since previous line> key=value … message`, and
every line is redacted by `redactText`/`redactValue` before it is written, so
API keys, bearer tokens, cookies and `--password` style arguments never reach
the file.

## Crash evidence

Two mechanisms exist because a TUI can die without an exception:

1. **Crash reports.** `Log.dumpCrash(error, extra)` writes
   `crash-<timestamp>.log` with the error, its stack and the in-memory tail of
   the log. It is called from the process-level fatal handlers (`index.ts`,
   `thread.ts`, `worker.ts`), from the TUI mount failure path and from the
   React/Solid error boundary.
2. **The ring buffer and `flush()`.** The last 400 written lines are kept in
   memory, and the exit path awaits `Log.flush()` so buffered lines reach disk
   before the process goes away.

If the process dies from a native fault (segfault in the renderer, SIGKILL),
there is no crash report — read `dev.log.1`, which is now the run that died.

## Levels

`DEBUG < INFO < WARN < ERROR`, default:

- dev checkout (`Installation.isLocal()`): `DEBUG`
- packaged/installed build: `INFO`

Override per run:

```bash
ARGUS_LOG_LEVEL=DEBUG argus          # or INFO / WARN / ERROR
argus --log-level DEBUG              # equivalent CLI flag
opencode --print-logs                # also echo to stderr instead of a file
```

`ARGUS_MIRROR_STDERR=1` forwards captured stderr to the real stderr as well
(useful when debugging a CLI path; it will corrupt a full-screen TUI).

## Adding logs

Use the structured logger, never `console`:

```ts
import * as Log from "@opencode-ai/core/util/log"

const log = Log.create({ service: "argus.verify" })
log.info("verifier started", { verifier: "xss", target })
log.error("verifier failed", { step: "execute", error: message })
```

Rules that keep the log usable:

- One line per event, ids in the keys (`session`, `phase`, `engagement`), not
  in the sentence.
- Log boundaries (started/finished) with `status` and `duration`, so a missing
  "finished" line is itself the signal that something died.
- Use `logger.time(message, extra)` for anything that can be slow.
- Never log secrets; if you must log a request, pass the object and let
  `redactValue` handle it.

## Tests

- `packages/opencode/test/util/log.test.ts` — rotation, flushing, crash reports
- `packages/opencode/test/cli/cmd/tui/log-capture.test.ts` — console/stderr
  capture, level mapping, frame skipping, truncation
