import * as Log from "@opencode-ai/core/util/log"

/**
 * Argus code writes a lot of diagnostics with `console.*` and
 * `process.stderr.write` (planner phases, approval gates, browser egress,
 * tool health). Inside a full-screen TUI that text either corrupts the frame or
 * disappears with the terminal, and it never reaches the log file — which is
 * exactly the window where the interesting failures happen.
 *
 * This installs a capture layer that mirrors those channels into the normal log
 * with a service tag, so "did the browser verify phase even run?" is answerable
 * after the fact. Renderer frames never go through stderr (OpenTUI writes to
 * stdout), but we still skip anything that looks like terminal control output.
 */

const escape = /\u001b(?:\[[0-9;?]*[a-zA-Z]|\][^\u0007]*\u0007)/g
const escapeAny = /\u001b/
const control = /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/

const maxLine = 2000
const service = "console"

let installed = false
let depth = 0

export function redactTerminal(text: string) {
  return text.replace(escape, "").replace(control, "")
}

function looksLikeFrame(text: string) {
  return text.length > 400 && escapeAny.test(text)
}

function format(args: unknown[]) {
  return args
    .map((value) => {
      if (typeof value === "string") return value
      if (value instanceof Error) return value.stack ?? `${value.name}: ${value.message}`
      if (typeof value === "object" && value !== null) {
        try {
          return JSON.stringify(value)
        } catch {
          return String(value)
        }
      }
      return String(value)
    })
    .join(" ")
}

function infer(text: string) {
  if (/(^|\s)(error|exception|fatal|traceback|failed|failure)\b/i.test(text)) return "error" as const
  if (/(^|\s)(warn|warning|deprecated)\b/i.test(text)) return "warn" as const
  return "info" as const
}

export type Captured = { channel: "console" | "stderr"; level: "info" | "warn" | "error"; line: string }

/**
 * Push captured text through the log. Exposed for tests so they can assert the
 * mapping without patching globals.
 */
export function captureLine(
  channel: Captured["channel"],
  text: string,
  write: (entry: Captured) => void,
  level?: Captured["level"],
) {
  // Test the raw payload first: a terminal frame is only recognisable while its
  // escape sequences are still in it.
  if (looksLikeFrame(text)) return
  const clean = redactTerminal(text)
  for (const raw of clean.split(/\r?\n/)) {
    const line = raw.trimEnd()
    if (!line.trim()) continue
    write({
      channel,
      level: level ?? infer(line),
      line: line.length > maxLine ? line.slice(0, maxLine) + ` …(+${line.length - maxLine} chars)` : line,
    })
  }
}

function logger() {
  return Log.create({ service })
}

function record(entry: Captured) {
  if (depth > 0) return
  depth++
  try {
    const log = logger()
    const extra = { channel: entry.channel }
    if (entry.level === "error") log.error("captured", { ...extra, text: entry.line })
    else if (entry.level === "warn") log.warn("captured", { ...extra, text: entry.line })
    else log.info("captured", { ...extra, text: entry.line })
  } finally {
    depth--
  }
}

export function installLogCapture(options?: { mirrorStderr?: boolean }) {
  if (installed) return () => {}
  installed = true
  const mirror = options?.mirrorStderr ?? process.env["ARGUS_MIRROR_STDERR"] === "1"

  // Keep the original function itself so release() restores the exact
  // reference it replaced, not a bound copy of it.
  const originalStderrWrite = process.stderr.write
  const previous = {
    write: originalStderrWrite.bind(process.stderr),
    log: console.log.bind(console),
    info: console.info.bind(console),
    debug: console.debug.bind(console),
    warn: console.warn.bind(console),
    error: console.error.bind(console),
    trace: console.trace.bind(console),
  }

  // Never send console output to the terminal while the TUI owns the screen:
  // a stray line shifts every frame. It is captured in the log instead.
  const silent = () => true
  console.log = (...args: unknown[]) => {
    captureLine("console", format(args), record)
    return silent()
  }
  console.info = (...args: unknown[]) => {
    captureLine("console", format(args), record)
    return silent()
  }
  console.debug = (...args: unknown[]) => {
    captureLine("console", format(args), record)
    return silent()
  }
  console.warn = (...args: unknown[]) => {
    captureLine("console", format(args), record, "warn")
    return silent()
  }
  console.error = (...args: unknown[]) => {
    captureLine("console", format(args), record, "error")
    return silent()
  }
  console.trace = (...args: unknown[]) => {
    captureLine("console", "trace " + format(args), record, "error")
    return silent()
  }

  process.stderr.write = ((chunk: any, encoding?: any, callback?: any) => {
    const done = typeof encoding === "function" ? encoding : callback
    const text = typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("utf8")
    try {
      captureLine("stderr", text, record)
    } catch {}
    if (mirror) {
      // The callback belongs to the caller's write. Hand it to the real stream so
      // it fires exactly once, from the write that actually happened.
      try {
        previous.write(chunk, encoding as any, callback as any)
        return true
      } catch {
        if (typeof done === "function") queueMicrotask(() => done())
        return false
      }
    }
    if (typeof done === "function") queueMicrotask(() => done())
    return true
  }) as typeof process.stderr.write

  return () => {
    installed = false
    process.stderr.write = originalStderrWrite
    console.log = previous.log
    console.info = previous.info
    console.debug = previous.debug
    console.warn = previous.warn
    console.error = previous.error
    console.trace = previous.trace
  }
}
