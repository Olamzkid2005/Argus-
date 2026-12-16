export * as Log from "./log"

import path from "path"
import fs from "fs/promises"
import { createWriteStream } from "fs"
import * as Global from "../global"
import { Schema } from "effect"
import { Glob } from "./glob"
import {
  isInternalSessionReference,
  isSensitiveKey,
  PLACEHOLDER,
  redactArgv,
  redactText,
  redactValue,
} from "./redaction"

export const Level = Schema.Literals(["DEBUG", "INFO", "WARN", "ERROR"]).annotate({
  identifier: "LogLevel",
  description: "Log level",
})
export type Level = Schema.Schema.Type<typeof Level>

const levelPriority: Record<Level, number> = {
  DEBUG: 0,
  INFO: 1,
  WARN: 2,
  ERROR: 3,
}
const keep = 10
const initializedRunID = "OPENCODE_LOG_INITIALIZED_RUN_ID"

let level: Level = "INFO"

function shouldLog(input: Level): boolean {
  return levelPriority[input] >= levelPriority[level]
}

export type Logger = {
  debug(message?: any, extra?: Record<string, any>): void
  info(message?: any, extra?: Record<string, any>): void
  error(message?: any, extra?: Record<string, any>): void
  warn(message?: any, extra?: Record<string, any>): void
  tag(key: string, value: string): Logger
  clone(): Logger
  time(
    message: string,
    extra?: Record<string, any>,
  ): {
    stop(): void
    [Symbol.dispose](): void
  }
}

const loggers = new Map<string, Logger>()

export const Default = create({ service: "default" })

/**
 * Minimal writable surface the disk sink needs. A test seam for write
 * failures; production always passes a real `fs.WriteStream`.
 */
export interface Sink {
  write(text: string, callback: (error?: Error | null) => void): unknown
  on(event: string, listener: (...args: any[]) => void): unknown
}

export interface Options {
  print: boolean
  dev?: boolean
  level?: Level
  /** Replace the log file stream (used to inject synchronous write failures). */
  sink?: Sink
  /** Replace the stderr fallback writer (used to observe degraded output). */
  stderr?: (text: string) => void
}

let logpath = ""
export function file() {
  return logpath
}

/**
 * Bound before anything else can wrap stderr. `--print-logs` and the degraded
 * fallback write here directly, so the TUI capture layer (which replaces
 * `process.stderr.write`) can never swallow the logger's own output.
 */
const stderrWrite = process.stderr.write.bind(process.stderr)

let printing = false
/** True when the logger echoes to stderr instead of writing a file. */
export function printMode() {
  return printing
}

let degraded = false
/** True once disk logging became unavailable (write error, closed stream). */
export function isDegraded() {
  return degraded
}

let stderrFallback = (text: string) => {
  stderrWrite(text)
}

let write: (msg: any) => Promise<number> | number = (msg: any) => {
  stderrWrite(msg)
  return msg.length
}

/**
 * Everything that is actually written is also kept in a small in-memory ring.
 * When the TUI dies from a native error or a renderer crash there is no stack
 * to catch, so the only post-mortem we can offer is the tail of what the app
 * was doing right before it vanished (see `dumpCrash`).
 */
const recentLimit = 400
const recent: string[] = []

function remember(line: string) {
  recent.push(line)
  if (recent.length > recentLimit) recent.splice(0, recent.length - recentLimit)
}

/** Lines currently buffered in memory, oldest first. */
export function tail(limit = recentLimit) {
  return recent.slice(-limit)
}

let outstanding = 0
const drainers = new Set<() => void>()

interface PendingWrite {
  settle: () => void
  /** Write this message to stderr if the disk sink never takes it. */
  fallback: () => void
}
const inFlight = new Set<PendingWrite>()

function pending(fallback: () => void, done: () => void): () => void {
  let settled = false
  const entry: PendingWrite = { fallback, settle: () => {} }
  entry.settle = () => {
    if (settled) return
    settled = true
    inFlight.delete(entry)
    outstanding--
    if (outstanding === 0) {
      for (const resolve of drainers) resolve()
      drainers.clear()
    }
    done()
  }
  outstanding++
  inFlight.add(entry)
  return entry.settle
}

/** Wait until every line handed to the disk logger has been written. */
export async function flush() {
  if (outstanding === 0) return
  await new Promise<void>((resolve) => {
    drainers.add(resolve)
  })
}

export async function init(options: Options) {
  if (options.level) level = options.level
  // A fresh sink starts healthy: the previous stream's failure says nothing
  // about this one.
  degraded = false
  stderrFallback = options.stderr ?? ((text: string) => {
    stderrWrite(text)
  })
  void cleanup(Global.Path.log)
  if (options.print) {
    // Echo only. Writing through `stderrWrite` (the pre-capture binding) keeps
    // the output visible even while the TUI owns process.stderr.
    printing = true
    write = (msg: any) => {
      stderrWrite(msg)
      return msg.length
    }
    return
  }
  printing = false
  logpath = path.join(
    Global.Path.log,
    options.dev ? "dev.log" : new Date().toISOString().split(".")[0].replace(/:/g, "") + ".log",
  )
  const runID = process.env.OPENCODE_RUN_ID
  const shouldTruncate = !options.dev || !runID || process.env[initializedRunID] !== runID
  // Rotate rather than truncate: the log of a run that died (crash, SIGKILL,
  // renderer failure) is the only post-mortem evidence we get, and truncating
  // it on the next launch destroyed that evidence.
  if (shouldTruncate) await rotate(logpath).catch(() => {})
  if (options.dev && runID) process.env[initializedRunID] = runID
  const stream: Sink = options.sink ?? createWriteStream(logpath, { flags: "a" })

  // Disk logging is best effort. A full disk, a revoked directory or a closed
  // stream must not throw into the caller (an exit handler, a render error) and
  // must not leave `flush()` waiting on writes that will never settle.
  const fail = () => {
    if (degraded) return
    degraded = true
    // Every message already handed to the dead sink still has to reach stderr
    // once, and its write has to settle: a stream that closed without invoking
    // its callback must not leave `flush()` waiting forever.
    for (const entry of [...inFlight]) {
      entry.fallback()
      entry.settle()
    }
    for (const resolve of drainers) resolve()
    drainers.clear()
  }
  stream.on("error", () => fail())
  stream.on("close", () => fail())

  write = async (msg: any) => {
    const text = String(msg)
    if (degraded) {
      stderrFallback(text)
      return text.length
    }
    // The message that trips the failure must not disappear: it is often the
    // one that says what went wrong. `delivered` keeps it to one stderr copy
    // when both the write callback and the stream error report the failure.
    let delivered = false
    const fallback = () => {
      if (delivered) return
      delivered = true
      stderrFallback(text)
    }
    return new Promise((resolve) => {
      const settle = pending(fallback, () => resolve(text.length))
      try {
        // The callback error is the only notice a failed write gives on some
        // platforms. Ignoring it left `flush()` waiting on a write that never
        // reached disk and the app believing logging still worked.
        stream.write(text, (error?: Error | null) => {
          if (error) {
            fallback()
            fail()
          }
          settle()
        })
      } catch {
        fallback()
        fail()
        settle()
      }
    })
  }
  process.env[logpathEnv] = logpath
  process.env[argusLogpathEnv] = logpath
  emit(
    "INFO",
    `${stamp()} +0ms service=default log=session file=${logpath} level=${level} pid=${process.pid} ` +
      `cwd=${process.cwd()} argv=${JSON.stringify(redactArgv(process.argv.slice(2)))}`,
  )
}

const logpathEnv = "OPENCODE_LOG_FILE"
const argusLogpathEnv = "ARGUS_LOG_FILE"

function stamp() {
  return new Date().toISOString().split(".")[0]
}

function emit(level: Level, line: string) {
  remember(line)
  void write(level.padEnd(5) + " " + line + (line.endsWith("\n") ? "" : "\n"))
}

/**
 * Write a crash report next to the normal log: the error, its stack and the
 * last few hundred log lines. This is what a silent TUI death leaves behind.
 */
export async function dumpCrash(error: unknown, extra?: Record<string, any>) {
  const dir = Global.Path.log
  // Millisecond precision plus the pid: two panes can die at once and must not
  // overwrite each other's report.
  const file = path.join(dir, `crash-${new Date().toISOString().replace(/[:.]/g, "-")}-${process.pid}.log`)
  const name = error instanceof Error ? error.name : typeof error
  const message = error instanceof Error ? error.message : String(error)
  const stack = error instanceof Error ? (error.stack ?? "") : ""
  const header = [
    `# Argus crash report ${stamp()}`,
    `pid=${process.pid} cwd=${process.cwd()} argv=${JSON.stringify(redactArgv(process.argv.slice(2)))}`,
    `log=${logpath} level=${level}`,
    extra ? `extra=${JSON.stringify(redactValue(extra))}` : undefined,
    "",
    `## ${name}: ${redactText(message)}`,
    redactText(stack),
    "",
    `## last ${recent.length} log lines`,
    ...recent.map((line) => redactText(line).trimEnd()),
    "",
  ]
  await fs.writeFile(file, header.filter((line) => line !== undefined).join("\n")).catch(() => {})
  await pruneCrash(dir)
  emit("ERROR", `${stamp()} +0ms service=default crash=report file=${file} error=${redactText(message)}`)
  return file
}

async function pruneCrash(dir: string) {
  const files = await Glob.scan("crash-*.log", { cwd: dir, absolute: false, include: "file" }).catch(() => [])
  const sorted = files.filter((file) => path.basename(file) === file).sort()
  if (sorted.length <= keep) return
  await Promise.all(
    sorted.slice(0, sorted.length - keep).map((file) => fs.unlink(path.join(dir, file)).catch(() => {})),
  )
}

async function rotate(file: string) {
  const previous = file + ".1"
  await fs.rename(file, previous).catch(() => {})
  await fs.truncate(file).catch(() => {})
}

async function cleanup(dir: string) {
  const files = (
    await Glob.scan("????-??-??T??????.log", {
      cwd: dir,
      absolute: false,
      include: "file",
    }).catch(() => [])
  )
    .filter((file) => path.basename(file) === file)
    .sort()
  if (files.length <= keep) return

  const doomed = files.slice(0, -keep)
  await Promise.all(doomed.map((file) => fs.unlink(path.join(dir, file)).catch(() => {})))
}

function formatError(error: Error, depth = 0): string {
  const result = error.message
  return error.cause instanceof Error && depth < 10
    ? result + " Caused by: " + formatError(error.cause, depth + 1)
    : result
}

let last = Date.now()
export function create(tags?: Record<string, any>) {
  tags = tags || {}

  const service = tags["service"]
  if (service && typeof service === "string") {
    const cached = loggers.get(service)
    if (cached) {
      return cached
    }
  }

  function build(message: any, extra?: Record<string, any>) {
    const prefix = Object.entries({
      ...tags,
      ...extra,
    })
      .filter(([_, value]) => value !== undefined && value !== null)
      .map(([key, value]) => {
        const prefix = `${key}=`
        // Structured extras are sanitized before serialization so a credential
        // under a JSON key cannot escape the text rules.
        if (value instanceof Error) return prefix + redactText(formatError(value))
        if (typeof value === "object") return prefix + JSON.stringify(redactValue(value))
        // Primitive extras are classified by key name too, so `{ DB_PASS: "..." }`
        // cannot slip through just because the value has no object wrapper.
        if (isSensitiveKey(key) && !isInternalSessionReference(key, value)) return prefix + PLACEHOLDER
        return prefix + value
      })
      .join(" ")
    const next = new Date()
    const diff = next.getTime() - last
    last = next.getTime()
    // Diagnostic logs are files on disk and outlive the process. Redact the
    // assembled line so a secret cannot survive in a stack trace or a
    // serialized argument dump.
    return redactText([next.toISOString().split(".")[0], "+" + diff + "ms", prefix, message].filter(Boolean).join(" "))
  }
  const result: Logger = {
    debug(message?: any, extra?: Record<string, any>) {
      if (shouldLog("DEBUG")) emit("DEBUG", build(message, extra))
    },
    info(message?: any, extra?: Record<string, any>) {
      if (shouldLog("INFO")) emit("INFO", build(message, extra))
    },
    error(message?: any, extra?: Record<string, any>) {
      if (shouldLog("ERROR")) emit("ERROR", build(message, extra))
    },
    warn(message?: any, extra?: Record<string, any>) {
      if (shouldLog("WARN")) emit("WARN", build(message, extra))
    },
    tag(key: string, value: string) {
      if (tags) tags[key] = value
      return result
    },
    clone() {
      return create({ ...tags })
    },
    time(message: string, extra?: Record<string, any>) {
      const now = Date.now()
      result.info(message, { status: "started", ...extra })
      function stop() {
        result.info(message, {
          status: "completed",
          duration: Date.now() - now,
          ...extra,
        })
      }
      return {
        stop,
        [Symbol.dispose]() {
          stop()
        },
      }
    },
  }

  if (service && typeof service === "string") {
    loggers.set(service, result)
  }

  return result
}
