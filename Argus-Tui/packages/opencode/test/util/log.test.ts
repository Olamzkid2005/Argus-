import { expect } from "bun:test"
import { Effect } from "effect"
import fs from "fs/promises"
import path from "path"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { Global } from "@opencode-ai/core/global"
import * as Log from "@opencode-ai/core/util/log"
import { tmpdirScoped } from "../fixture/fixture"
import { testEffect } from "../lib/effect"

const it = testEffect(CrossSpawnSpawner.defaultLayer)

function files(dir: string) {
  return Effect.gen(function* () {
    let last = ""
    let same = 0

    for (let i = 0; i < 50; i++) {
      const list = yield* Effect.promise(() => fs.readdir(dir).then((files) => files.sort()))
      const next = JSON.stringify(list)
      same = next === last ? same + 1 : 0
      if (same >= 2 && list.length === 11) return list
      last = next
      yield* Effect.sleep("10 millis")
    }

    return yield* Effect.promise(() => fs.readdir(dir).then((files) => files.sort()))
  })
}

it.live("init cleanup keeps the newest timestamped logs", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    yield* Effect.addFinalizer(() => Effect.sync(() => (Global.Path.log = log)))
    const dir = yield* tmpdirScoped()
    Global.Path.log = dir

    const list = Array.from({ length: 12 }, (_, i) => `2000-01-${String(i + 1).padStart(2, "0")}T000000.log`)

    yield* Effect.all(list.map((file) => Effect.promise(() => fs.writeFile(path.join(dir, file), file))))

    yield* Effect.promise(() => Log.init({ print: false, dev: false }))

    const next = yield* files(dir)

    expect(next).not.toContain(list[0]!)
    expect(next).toContain(list.at(-1)!)
  }),
)

it.live("local dev log is not truncated twice for the same run", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "run-1"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID

    yield* Effect.promise(() => Log.init({ print: false, dev: true }))
    yield* Effect.promise(() => fs.writeFile(path.join(dir, "dev.log"), "main startup\n"))
    yield* Effect.promise(() => Log.init({ print: false, dev: true }))

    expect(yield* Effect.promise(() => fs.readFile(path.join(dir, "dev.log"), "utf8"))).toContain("main startup")
  }),
)

it.live("a new run keeps the previous run's dev log as dev.log.1", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "crashed-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID

    yield* Effect.promise(() => Log.init({ print: false, dev: true }))
    // What a crashed run leaves behind: the tail of its log.
    yield* Effect.promise(() => fs.writeFile(path.join(dir, "dev.log"), "ERROR fatal render error\n"))

    // The next launch must not destroy that evidence.
    process.env.OPENCODE_RUN_ID = "next-run"
    yield* Effect.promise(() => Log.init({ print: false, dev: true }))

    expect(yield* Effect.promise(() => fs.readFile(path.join(dir, "dev.log.1"), "utf8"))).toContain(
      "ERROR fatal render error",
    )
    // The new run writes its own header asynchronously; the assertion is that
    // none of the previous run's content survived, not that the file is empty.
    expect(yield* Effect.promise(() => fs.readFile(path.join(dir, "dev.log"), "utf8"))).not.toContain(
      "ERROR fatal render error",
    )
  }),
)

it.live("flush waits for buffered lines to reach the file", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "flush-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.promise(() => Log.init({ print: false, dev: true, level: "DEBUG" }))

    Log.Default.info("last line before dying", { marker: "flush" })
    yield* Effect.promise(() => Log.flush())

    expect(yield* Effect.promise(() => fs.readFile(path.join(dir, "dev.log"), "utf8"))).toContain(
      "last line before dying",
    )
  }),
)

it.live("the session header redacts sensitive process arguments", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    const argv = process.argv
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        process.argv = argv
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "argv-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    // Both forms a shell accepts, plus a token that only the text rules catch.
    process.argv = [...argv, "--password", "hunter2-secret", "--api-key=sk-live-abcdef123456", "--token", "bearer-value"]
    yield* Effect.promise(() => Log.init({ print: false, dev: true }))
    yield* Effect.promise(() => Log.flush())

    const text = yield* Effect.promise(() => fs.readFile(path.join(dir, "dev.log"), "utf8"))
    expect(text).toContain("argv=")
    // The flag stays readable; its value does not reach the file.
    expect(text).toContain("--password")
    expect(text).not.toContain("hunter2-secret")
    expect(text).not.toContain("sk-live-abcdef123456")
    expect(text).not.toContain("bearer-value")
  }),
)

it.live("a crash report redacts sensitive process arguments", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    const argv = process.argv
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        process.argv = argv
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "crash-argv-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    process.argv = [...argv, "--password", "crash-hunter2", "--api-key=sk-crash-abcdef123456"]
    yield* Effect.promise(() => Log.init({ print: false, dev: true }))
    const file = yield* Effect.promise(() => Log.dumpCrash(new Error("boom")))
    yield* Effect.promise(() => Log.flush())

    const text = yield* Effect.promise(() => fs.readFile(file!, "utf8"))
    expect(text).not.toContain("crash-hunter2")
    expect(text).not.toContain("sk-crash-abcdef123456")
    expect(text).toContain("--password")
  }),
)

it.live("a failed disk write degrades logging instead of hanging flush", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "degraded-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    // A write that fails asynchronously: the callback gets an error and the
    // stream emits nothing else, which is what a full disk looks like.
    const sink: Log.Sink = {
      write(_text, callback) {
        queueMicrotask(() => callback(new Error("ENOSPC: no space left on device")))
        return true
      },
      on() {
        return undefined
      },
    }
    yield* Effect.promise(() => Log.init({ print: false, dev: true, sink }))

    Log.Default.info("logging must survive a dead disk")
    // The failure arrives in the write callback, one microtask later.
    yield* Effect.sleep("10 millis")
    expect(Log.isDegraded()).toBe(true)
    // Must settle, not wait for a write that will never land.
    yield* Effect.promise(() => Log.flush())
  }),
)

it.live("a failed disk write keeps the triggering message in the fallback once", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "fallback-once-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    const written: string[] = []
    const sink: Log.Sink = {
      write(_text, callback) {
        queueMicrotask(() => callback(new Error("ENOSPC: no space left on device")))
        return true
      },
      on() {
        return undefined
      },
    }
    yield* Effect.promise(() =>
      Log.init({ print: false, dev: true, sink, stderr: (text) => written.push(text) }),
    )

    Log.Default.info("triggering write failure")
    yield* Effect.sleep("10 millis")
    yield* Effect.promise(() => Log.flush())

    expect(Log.isDegraded()).toBe(true)
    const fallback = written.join("")
    expect(fallback).toContain("triggering write failure")
    // Once, even though both the callback error and the fail sweep report it.
    expect(fallback.split("triggering write failure").length - 1).toBe(1)

    // Later messages use the fallback too.
    Log.Default.info("after degrade")
    expect(written.join("")).toContain("after degrade")
  }),
)

it.live("a closed sink that never calls back settles flush and preserves pending lines", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "closed-sink-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    const written: string[] = []
    let close: (() => void) | undefined
    const sink: Log.Sink = {
      write() {
        // A stream that died without ever calling the write callback.
        return true
      },
      on(event, listener) {
        if (event === "close") close = () => listener()
        return undefined
      },
    }
    yield* Effect.promise(() =>
      Log.init({ print: false, dev: true, sink, stderr: (text) => written.push(text) }),
    )

    Log.Default.info("pending before close")
    expect(close).toBeDefined()
    close?.()

    expect(Log.isDegraded()).toBe(true)
    // Must settle: the pending write was settled by the failure sweep.
    yield* Effect.promise(() => Log.flush())
    expect(written.join("")).toContain("pending before close")
  }),
)

it.live("a crash report carries the error, the stack and the recent log tail", () =>
  Effect.gen(function* () {
    const log = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        Global.Path.log = log
        if (runID === undefined) delete process.env.OPENCODE_RUN_ID
        else process.env.OPENCODE_RUN_ID = runID
        if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
        else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
      }),
    )

    const dir = yield* tmpdirScoped()
    Global.Path.log = dir
    process.env.OPENCODE_RUN_ID = "crash-run"
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    yield* Effect.promise(() => Log.init({ print: false, dev: true, level: "DEBUG" }))

    Log.Default.info("session opened", { session: "ses_child", parent: "ses_parent" })
    const file = yield* Effect.promise(() => Log.dumpCrash(new TypeError("undefined is not an object"), { kind: "render" }))
    yield* Effect.promise(() => Log.flush())

    const text = yield* Effect.promise(() => fs.readFile(file!, "utf8"))
    expect(text).toContain("Argus crash report")
    expect(text).toContain("TypeError: undefined is not an object")
    expect(text).toContain('"kind":"render"')
    expect(text).toContain("session opened")
    expect(text).toContain("ses_child")
    expect(path.basename(file!)).toStartWith("crash-")
  }),
)
