export * as Log from "./log"

import path from "path"
import fs from "fs/promises"
import { createWriteStream } from "fs"
import * as Global from "../global"
import { Schema } from "effect"
import { Glob } from "./glob"
import { isSensitiveKey, PLACEHOLDER, redactText, redactValue } from "./redaction"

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

export interface Options {
  print: boolean
  dev?: boolean
  level?: Level
}

let logpath = ""
export function file() {
  return logpath
}
let write = (msg: any) => {
  process.stderr.write(msg)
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

function pending(done: () => void) {
  outstanding++
  let settled = false
  return () => {
    if (settled) return
    settled = true
    outstanding--
    if (outstanding === 0) {
      for (const resolve of drainers) resolve()
      drainers.clear()
    }
    done()
  }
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
  void cleanup(Global.Path.log)
  if (options.print) return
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
  const stream = createWriteStream(logpath, { flags: "a" })
  write = async (msg: any) => {
    const text = String(msg)
    return new Promise((resolve) => {
      const settle = pending(() => resolve(text.length))
      try {
        stream.write(text, () => settle())
      } catch {
        // A logger that throws into its caller can take down whatever was being
        // logged (an exit handler, a render error). Writing diagnostics must
        // never be able to do that.
        settle()
      }
    })
  }
  process.env[logpathEnv] = logpath
  emit(
    "INFO",
    `${stamp()} +0ms service=default log=session file=${logpath} level=${level} pid=${process.pid} ` +
      `cwd=${process.cwd()} argv=${JSON.stringify(process.argv.slice(2))}`,
  )
}

const logpathEnv = "OPENCODE_LOG_FILE"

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
  const file = path.join(dir, `crash-${stamp().replace(/:/g, "")}.log`)
  const name = error instanceof Error ? error.name : typeof error
  const message = error instanceof Error ? error.message : String(error)
  const stack = error instanceof Error ? (error.stack ?? "") : ""
  const header = [
    `# Argus crash report ${stamp()}`,
    `pid=${process.pid} cwd=${process.cwd()} argv=${JSON.stringify(process.argv.slice(2))}`,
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
        if (isSensitiveKey(key)) return prefix + PLACEHOLDER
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
