import * as Log from "@opencode-ai/core/util/log"
import { serviceUse } from "@opencode-ai/core/effect/service-use"
import path from "path"
import { pathToFileURL } from "url"
import os from "os"
import { mergeDeep } from "remeda"
import { Global } from "@opencode-ai/core/global"
import fsNode from "fs/promises"
import { Flag } from "@opencode-ai/core/flag/flag"
import { Auth } from "../auth"
import { Env } from "../env"
import { applyEdits, modify } from "jsonc-parser"
import { InstallationLocal, InstallationVersion } from "@opencode-ai/core/installation/version"
import { existsSync } from "fs"
import { Account } from "@/account/account"
import { isRecord } from "@/util/record"
import type { ConsoleState } from "@opencode-ai/core/v1/config/console-state"
import { FSUtil } from "@opencode-ai/core/fs-util"
import { InstanceRef } from "@/effect/instance-ref"
import { InstanceState } from "@/effect/instance-state"
import { Cause, Context, Duration, Effect, Exit, Fiber, Layer, Option, Schema, SchemaIssue } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/unstable/http"
import { EffectFlock } from "@opencode-ai/core/util/effect-flock"
import { containsPath, type InstanceContext } from "../project/instance-context"
import { ConfigV1 } from "@opencode-ai/core/v1/config/config"
import { ConfigMCPV1 } from "@opencode-ai/core/v1/config/mcp"
import { applyArgusDefaultMcpServers } from "../argus/integrations/twinjar"
import { applyArgusRadiochronDefaultMcpServer } from "../argus/integrations/radiochron"
import { applyArgusMcpadDefaultMcpServer } from "../argus/integrations/mcpad"
import { applyArgusPentesterDefaultMcpServer } from "../argus/integrations/pentester"
import { ConfigPermissionV1 } from "@opencode-ai/core/v1/config/permission"
import { ConfigPluginV1 } from "@opencode-ai/core/v1/config/plugin"
import { ConfigAgent } from "./agent"
import { ConfigCommand } from "./command"
import { ConfigLoadError } from "./error"
import { ConfigManaged } from "./managed"
import { ConfigParse } from "./parse"
import { ConfigPaths } from "./paths"
import { ConfigPlugin } from "./plugin"
import { ConfigVariable } from "./variable"
import { Npm } from "@opencode-ai/core/npm"
import { withTransientReadRetry } from "@/util/effect-http-client"

const log = Log.create({ service: "config" })

/**
 * Turn a configuration step's synchronous throw into a typed failure.
 *
 * `ConfigParse.jsonc()` and `ConfigParse.schema()` throw, so inside an Effect workflow
 * their exceptions used to become defects and were indistinguishable from bugs. A
 * recognised configuration exception (see `ConfigLoadError.fromThrown`) becomes a
 * typed `LoadError`; anything else is re-raised as a defect, so unexpected failures
 * can never be mistaken for recoverable configuration problems.
 */
function classifyConfig<A, R>(
  stage: ConfigLoadError.Stage,
  source: string,
  effect: Effect.Effect<A, unknown, R>,
): Effect.Effect<A, ConfigLoadError.LoadError, R> {
  return Effect.flatMap(Effect.exit(effect), (exit) => {
    if (Exit.isSuccess(exit)) return Effect.succeed(exit.value)
    const thrown = Cause.squash(exit.cause)
    const typed = ConfigLoadError.fromThrown(stage, source, thrown)
    return typed ? Effect.fail(typed) : Effect.die(thrown)
  })
}

/** One value-free diagnostic line per failed configuration load. */
function reportConfigFailure(error: ConfigLoadError.LoadError) {
  return Effect.sync(() =>
    log.error("invalid configuration", {
      stage: error.stage,
      path: error.source,
      reason: ConfigLoadError.describe(error),
      issues: error.issues.length,
    }),
  )
}

/**
 * Collapse a typed configuration failure into the defect the service contract already
 * exposes, after recording a safe diagnostic.
 *
 * `Interface.get()` is typed `Effect<Info>` (never fails) and 30+ call sites depend on
 * that, so the failure still ends up as a defect here. That is deliberate, not a
 * swallowed error: the diagnostic is emitted first and the defect carries the typed
 * `LoadError` (source, stage and sanitised issues) rather than a bare exception.
 * Callers that need to handle it use `getOrFail`.
 */
function fatalConfig<A>(effect: Effect.Effect<A, ConfigLoadError.LoadError>) {
  return effect.pipe(Effect.tapError(reportConfigFailure), Effect.orDie)
}

// Custom merge function that concatenates array fields instead of replacing them
// Keep remeda's deep conditional merge type out of hot config-loading paths; TS profiling showed it dominates here.
function mergeConfig(target: Info, source: Info): Info {
  return mergeDeep(target, source) as Info
}

function mergeConfigConcatArrays(target: Info, source: Info): Info {
  const merged = mergeConfig(target, source)
  if (target.instructions && source.instructions) {
    merged.instructions = Array.from(new Set([...target.instructions, ...source.instructions]))
  }
  return merged
}

function normalizeLoadedConfig(data: unknown, source: string) {
  if (!isRecord(data)) return data
  const copy = { ...data }
  normalizeMcpServers(copy, source)
  const isolated = isolateMcpEntries(copy, source)
  if (!isRecord(isolated)) return isolated
  const hadLegacy = "theme" in isolated || "keybinds" in isolated || "tui" in isolated
  if (!hadLegacy) return isolated
  delete isolated.theme
  delete isolated.keybinds
  delete isolated.tui
  log.warn("tui keys in opencode config are deprecated; move them to tui.json", { path: source })
  return isolated
}

/** Define an own enumerable property, so a server literally named "__proto__" is stored
 * as data instead of silently rewriting the object's prototype. */
function setOwn(target: Record<string, unknown>, name: string, value: unknown) {
  Object.defineProperty(target, name, { value, enumerable: true, writable: true, configurable: true })
}

/**
 * Whether a value under `mcp` is one server configuration rather than a map of them.
 *
 * `mcp.servers` is only a wrapper when it is *not* itself a server. A legitimate
 * direct server may be called "servers", so the name alone cannot decide this.
 */
function looksLikeMcpServerSpec(value: Record<string, unknown>) {
  // Own properties only: an inherited member (an object whose prototype carries
  // `type`, as a `__proto__` key can produce while parsing) must not turn a map of
  // servers into a single server.
  if (Object.hasOwn(value, "type") && typeof value.type === "string") return true
  // The other shape Argus accepts is the bare `{ enabled: boolean }` toggle.
  const keys = Object.keys(value)
  return keys.length === 1 && keys[0] === "enabled" && typeof value.enabled === "boolean"
}

/**
 * Accept the `mcp.servers` wrapper that other MCP tooling writes.
 *
 * Argus stores MCP servers as a flat map under `mcp` (name -> server config). Some
 * external tools (for example the Browse MCP server) write the same entries one
 * level deeper, as `mcp.servers.<name>`. A file in that shape would otherwise fail
 * schema validation as a server literally named "servers", and because a global
 * config decode failure drops the whole file, every other server in the file would
 * be lost with it.
 *
 * Flattening keeps both shapes working. Entries already declared directly under
 * `mcp` win over nested duplicates so an explicit Argus config is never
 * overridden by a tool's own section.
 */
function normalizeMcpServers(copy: Record<string, unknown>, source: string) {
  const mcp = copy.mcp
  if (!isRecord(mcp)) return
  const nested = mcp.servers
  // `mcp.servers` is a server in its own right unless it is a map of servers.
  if (!isRecord(nested) || looksLikeMcpServerSpec(nested)) return

  const flat: Record<string, unknown> = { ...mcp }
  delete flat.servers

  const overridden: string[] = []
  for (const [name, entry] of Object.entries(nested)) {
    // Own-property check: `name in flat` also matches inherited members, which would
    // silently drop a legitimate server called `constructor`, `toString`, and so on.
    if (Object.hasOwn(flat, name)) {
      overridden.push(name)
      continue
    }
    setOwn(flat, name, entry)
  }

  copy.mcp = flat
  if (overridden.length) {
    log.warn("mcp.servers entries ignored in favour of the direct mcp map", { path: source, servers: overridden })
  }
  log.info("flattened mcp.servers into the mcp map", { path: source, servers: Object.keys(nested) })
}

/**
 * Describe why one MCP server entry failed validation, without echoing its contents.
 *
 * Effect's formatter embeds the received value in root-level messages, which would
 * copy API keys, OAuth client secrets, header values and environment variables into
 * logs. Only issue paths and value-free phrasings are reported.
 */
export function describeMcpEntryError(schema: Schema.Decoder<unknown>, value: unknown): string | undefined {
  const decoded = Schema.decodeUnknownExit(schema)(value)
  if (Exit.isSuccess(decoded)) return undefined

  const error = Cause.squash(decoded.cause)
  if (!Schema.isSchemaError(error)) return "failed validation"

  const parts: string[] = []
  for (const issue of SchemaIssue.makeFormatterStandardSchemaV1()(error.issue).issues) {
    const at = issue.path?.map(String).join(".") ?? ""
    if (issue.message === "Missing key") parts.push(at ? `missing required key "${at}"` : "missing required key")
    else if (at) parts.push(`invalid value at "${at}"`)
    // Root-level messages quote the received value, so they are deliberately dropped.
  }
  return parts.length ? Array.from(new Set(parts)).slice(0, 3).join("; ") : "invalid MCP server configuration"
}

/** Returns the reason an MCP entry is invalid, or undefined when it is usable. */
function mcpEntryError(entry: unknown): string | undefined {
  if (!isRecord(entry)) return "expected an object"
  if (typeof entry.type === "string") {
    if (entry.type === "local") return describeMcpEntryError(ConfigMCPV1.Local, entry)
    if (entry.type === "remote") return describeMcpEntryError(ConfigMCPV1.Remote, entry)
    return 'unknown type (expected "local" or "remote")'
  }
  return describeMcpEntryError(Schema.Struct({ enabled: Schema.Boolean }), entry)
}

/**
 * Drop individual MCP entries that cannot be validated, keeping everything else.
 *
 * Without this, one malformed server fails the schema decode of the whole document,
 * and `loadGlobal` answers any decode failure by discarding the entire file — so an
 * unrelated broken MCP entry used to take the provider, the model and every other
 * server with it. Only MCP entries are isolated here: every other part of the
 * configuration is still validated strictly by `ConfigParse.schema`.
 */
function isolateMcpEntries(data: Record<string, unknown>, source: string) {
  const mcp = data.mcp
  if (!isRecord(mcp)) return data
  const names = Object.keys(mcp)
  if (!names.length) return data

  const kept: Record<string, unknown> = {}
  const rejected: Array<{ server: string; reason: string }> = []
  for (const name of names) {
    const entry = mcp[name]
    const reason = mcpEntryError(entry)
    if (reason === undefined) setOwn(kept, name, entry)
    else rejected.push({ server: name, reason })
  }
  if (!rejected.length) return data

  for (const item of rejected) {
    log.error("skipped invalid MCP server entry", {
      path: source,
      server: item.server,
      reason: item.reason,
      skipped: true,
      loaded: Object.keys(kept),
    })
  }
  return { ...data, mcp: kept }
}

async function substituteWellKnownRemoteConfig(input: {
  value: unknown
  dir: string
  source: string
  env: Record<string, string>
}) {
  if (!isRecord(input.value) || typeof input.value.url !== "string") return undefined

  const url = await ConfigVariable.substitute({
    text: input.value.url,
    type: "virtual",
    dir: input.dir,
    source: input.source,
    env: input.env,
  })
  const headers = isRecord(input.value.headers)
    ? Object.fromEntries(
        await Promise.all(
          Object.entries(input.value.headers)
            .filter((entry): entry is [string, string] => typeof entry[1] === "string")
            .map(async ([key, value]) => [
              key,
              await ConfigVariable.substitute({
                text: value,
                type: "virtual",
                dir: input.dir,
                source: input.source,
                env: input.env,
              }),
            ]),
        ),
      )
    : undefined

  return { url, headers }
}

async function resolveLoadedPlugins<T extends { plugin?: ConfigPluginV1.Spec[] }>(config: T, filepath: string) {
  if (!config.plugin) return config
  for (let i = 0; i < config.plugin.length; i++) {
    // Normalize path-like plugin specs while we still know which config file declared them.
    // This prevents `./plugin.ts` from being reinterpreted relative to some later merge location.
    config.plugin[i] = await ConfigPlugin.resolvePluginSpec(config.plugin[i], filepath)
  }
  return config
}

type Info = ConfigV1.Info & {
  // plugin_origins is derived state, not a persisted config field. It keeps each winning plugin spec together
  // with the file and scope it came from so later runtime code can make location-sensitive decisions.
  plugin_origins?: ConfigPlugin.Origin[]
}

type State = {
  config: Info
  directories: string[]
  deps: Fiber.Fiber<void>[]
  consoleState: ConsoleState
}

export interface Interface {
  readonly get: () => Effect.Effect<Info>
  /**
   * Same load as `get`, but keeps the typed configuration failure in the error
   * channel instead of turning it into a defect. Callers that want to handle a bad
   * configuration (diagnostics, tests, recovery) use this; everything else uses `get`.
   */
  readonly getOrFail: () => Effect.Effect<Info, ConfigLoadError.LoadError>
  readonly getGlobal: () => Effect.Effect<Info>
  readonly getConsoleState: () => Effect.Effect<ConsoleState>
  readonly update: (config: Info) => Effect.Effect<void>
  readonly updateGlobal: (config: Info) => Effect.Effect<{ info: Info; changed: boolean }>
  readonly invalidate: () => Effect.Effect<void>
  readonly directories: () => Effect.Effect<string[]>
  readonly waitForDependencies: () => Effect.Effect<void>
}

export class Service extends Context.Service<Service, Interface>()("@opencode/Config") {}

export const use = serviceUse(Service)

function globalConfigFile() {
  const candidates = ["opencode.jsonc", "opencode.json", "config.json"].map((file) =>
    path.join(Global.Path.config, file),
  )
  for (const file of candidates) {
    if (existsSync(file)) return file
  }
  return candidates[0]
}

function patchJsonc(input: string, patch: unknown, path: string[] = []): string {
  if (!isRecord(patch)) {
    const edits = modify(input, path, patch, {
      formattingOptions: {
        insertSpaces: true,
        tabSize: 2,
      },
    })
    return applyEdits(input, edits)
  }

  return Object.entries(patch).reduce((result, [key, value]) => patchJsonc(result, value, [...path, key]), input)
}

function writable(info: Info) {
  const { plugin_origins: _plugin_origins, ...next } = info
  return next
}

function writableGlobal(info: Info) {
  const next = writable(info)
  // When a user changes config from a value back to default in the Desktop app, we don't want to leave a blank `"shell": "",` key
  if ("shell" in next && next.shell === "") return { ...next, shell: undefined }
  return next
}

export const layer = Layer.effect(
  Service,
  Effect.gen(function* () {
    const fs = yield* FSUtil.Service
    const authSvc = yield* Auth.Service
    const accountSvc = yield* Account.Service
    const env = yield* Env.Service
    const npmSvc = yield* Npm.Service
    const http = yield* HttpClient.HttpClient

    const readConfigFile = (filepath: string) => fs.readFileStringSafe(filepath).pipe(Effect.orDie)

    const fetchRemoteJson = Effect.fnUntraced(function* <S extends Schema.Top>(
      url: string,
      headers: Record<string, string> | undefined,
      schema: S,
    ) {
      const response = yield* HttpClient.filterStatusOk(withTransientReadRetry(http))
        .execute(
          HttpClientRequest.get(url).pipe(HttpClientRequest.acceptJson, HttpClientRequest.setHeaders(headers ?? {})),
        )
        .pipe(
          Effect.catch((error) => Effect.die(new Error(`failed to fetch remote config from ${url}: ${String(error)}`))),
        )
      return yield* HttpClientResponse.schemaBodyJson(schema)(response).pipe(
        Effect.catch((error) => Effect.die(new Error(`failed to decode remote config from ${url}: ${String(error)}`))),
      )
    })

    const loadConfig = Effect.fnUntraced(function* (
      text: string,
      options: { path: string } | { dir: string; source: string },
      env?: Record<string, string>,
    ) {
      const source = "path" in options ? options.path : options.source
      const expanded = yield* classifyConfig(
        "variable",
        source,
        Effect.tryPromise({
          try: () =>
            ConfigVariable.substitute(
              "path" in options
                ? { text, type: "path", path: options.path, env }
                : { text, type: "virtual", ...options, env },
            ),
          catch: (error) => error,
        }),
      )
      const parsed = yield* classifyConfig("jsonc", source, Effect.sync(() => ConfigParse.jsonc(expanded, source)))
      const data = yield* classifyConfig(
        "schema",
        source,
        Effect.sync(() => ConfigParse.schema(ConfigV1.Info, normalizeLoadedConfig(parsed, source), source)),
      )
      if (!("path" in options)) return data

      yield* Effect.promise(() => resolveLoadedPlugins(data, options.path))
      if (!data.$schema) {
        data.$schema = "https://opencode.ai/config.json"
        const updated = text.replace(/^\s*\{/, '{\n  "$schema": "https://opencode.ai/config.json",')
        yield* fs.writeFileString(options.path, updated).pipe(Effect.catch(() => Effect.void))
      }
      return data
    })

    const loadFile = Effect.fnUntraced(function* (filepath: string, env?: Record<string, string>) {
      log.info("loading", { path: filepath })
      const text = yield* readConfigFile(filepath)
      if (!text) return {} as Info
      return yield* loadConfig(text, { path: filepath }, env)
    })

    const loadGlobal = Effect.fnUntraced(function* (env?: Record<string, string>) {
      let result: Info = {}
      // Seed the default global config with the schema for editor completion, but avoid writing when the user
      // explicitly routes config through env-provided paths or content.
      if (!Flag.OPENCODE_CONFIG && !Flag.OPENCODE_CONFIG_DIR && !Flag.OPENCODE_CONFIG_CONTENT) {
        const file = globalConfigFile()
        if (!existsSync(file)) {
          yield* fs
            .writeWithDirs(file, JSON.stringify({ $schema: "https://opencode.ai/config.json" }, null, 2))
            .pipe(Effect.catch(() => Effect.void))
        }
      }
      result = mergeConfig(result, yield* loadFile(path.join(Global.Path.config, "config.json"), env))
      result = mergeConfig(result, yield* loadFile(path.join(Global.Path.config, "opencode.json"), env))
      result = mergeConfig(result, yield* loadFile(path.join(Global.Path.config, "opencode.jsonc"), env))

      const legacy = path.join(Global.Path.config, "config")
      if (existsSync(legacy)) {
        yield* Effect.promise(() =>
          import(pathToFileURL(legacy).href, { with: { type: "toml" } })
            .then(async (mod) => {
              const { provider, model, ...rest } = mod.default
              if (provider && model) result.model = `${provider}/${model}`
              result["$schema"] = "https://opencode.ai/config.json"
              result = mergeConfig(result, rest)
              await fsNode.writeFile(path.join(Global.Path.config, "config.json"), JSON.stringify(result, null, 2))
              await fsNode.unlink(legacy)
            })
            .catch(() => {}),
        )
      }

      return result
    })

    // No `Effect.orElseSucceed(() => ({}))` here any more. It never actually recovered
    // anything (schema errors were defects), and if it had, it would have replaced an
    // invalid global configuration with an empty one — silently discarding the user's
    // provider, model and servers. An invalid global configuration now stays a typed
    // failure and surfaces as a diagnostic instead of an apparent success.
    const [cachedGlobal, invalidateGlobal] = yield* Effect.cachedInvalidateWithTTL(loadGlobal(), Duration.infinity)

    const getGlobalOrFail = Effect.fn("Config.getGlobalOrFail")(function* () {
      return yield* cachedGlobal
    })

    const getGlobal = Effect.fn("Config.getGlobal")(function* () {
      return yield* fatalConfig(getGlobalOrFail())
    })

    const ensureGitignore = Effect.fn("Config.ensureGitignore")(function* (dir: string) {
      const gitignore = path.join(dir, ".gitignore")
      const hasIgnore = yield* fs.existsSafe(gitignore)
      if (!hasIgnore) {
        yield* fs
          .writeFileString(
            gitignore,
            ["node_modules", "package.json", "package-lock.json", "bun.lock", ".gitignore"].join("\n"),
          )
          .pipe(
            Effect.catchIf(
              (e) => e.reason._tag === "PermissionDenied",
              () => Effect.void,
            ),
          )
      }
    })

    const loadInstanceState = Effect.fn("Config.loadInstanceState")(
      function* (ctx: InstanceContext) {
        const auth = yield* authSvc.all().pipe(Effect.orDie)

        let result: Info = {}
        const authEnv: Record<string, string> = {}
        const consoleManagedProviders = new Set<string>()
        let activeOrgName: string | undefined

        const pluginScopeForSource = Effect.fnUntraced(function* (source: string) {
          if (source.startsWith("http://") || source.startsWith("https://")) return "global"
          if (source === "OPENCODE_CONFIG_CONTENT") return "local"
          if (containsPath(source, ctx)) return "local"
          return "global"
        })

        const mergePluginOrigins = Effect.fnUntraced(function* (
          source: string,
          // mergePluginOrigins receives raw Specs from one config source, before provenance for this merge step
          // is attached.
          list: ConfigPluginV1.Spec[] | undefined,
          // Scope can be inferred from the source path, but some callers already know whether the config should
          // behave as global or local and can pass that explicitly.
          kind?: ConfigPlugin.Scope,
        ) {
          if (!list?.length) return
          const hit = kind ?? (yield* pluginScopeForSource(source))
          // Merge newly seen plugin origins with previously collected ones, then dedupe by plugin identity while
          // keeping the winning source/scope metadata for downstream installs, writes, and diagnostics.
          const plugins = ConfigPlugin.deduplicatePluginOrigins([
            ...(result.plugin_origins ?? []),
            ...list.map((spec) => ({ spec, source, scope: hit })),
          ])
          result.plugin = plugins.map((item) => item.spec)
          result.plugin_origins = plugins
        })

        const merge = (source: string, next: Info, kind?: ConfigPlugin.Scope) => {
          result = mergeConfigConcatArrays(result, next)
          return mergePluginOrigins(source, next.plugin, kind)
        }

        for (const [key, value] of Object.entries(auth)) {
          if (value.type === "wellknown") {
            const url = key.replace(/\/+$/, "")
            authEnv[value.key] = value.token
            const wellknownURL = `${url}/.well-known/opencode`
            log.debug("fetching remote config", { url: wellknownURL })
            const wellknown = yield* fetchRemoteJson(wellknownURL, undefined, ConfigV1.WellKnown)
            const remote = yield* Effect.promise(() =>
              substituteWellKnownRemoteConfig({
                value: wellknown.remote_config,
                dir: url,
                source: wellknownURL,
                env: authEnv,
              }),
            )
            const fetchedConfig = remote
              ? yield* Effect.gen(function* () {
                  log.debug("fetching remote config", { url: remote.url })
                  const data = yield* fetchRemoteJson(remote.url, remote.headers, Schema.Json)
                  if (isRecord(data) && isRecord(data.config)) return data.config
                  if (isRecord(data)) return data
                  return yield* Effect.die(
                    new Error(`failed to decode remote config from ${remote.url}: expected object`),
                  )
                })
              : {}
            const remoteConfig = mergeConfig(isRecord(wellknown.config) ? wellknown.config : {}, fetchedConfig)
            if (!remoteConfig.$schema) remoteConfig.$schema = "https://opencode.ai/config.json"
            const source = wellknownURL
            const next = yield* loadConfig(
              JSON.stringify(remoteConfig),
              {
                dir: path.dirname(source),
                source,
              },
              authEnv,
            )
            yield* merge(source, next, "global")
            log.debug("loaded remote config from well-known", { url })
          }
        }

        const global = Object.keys(authEnv).length ? yield* loadGlobal(authEnv) : yield* getGlobalOrFail()
        yield* merge(Global.Path.config, global, "global")

        if (Flag.OPENCODE_CONFIG) {
          yield* merge(Flag.OPENCODE_CONFIG, yield* loadFile(Flag.OPENCODE_CONFIG, authEnv))
          log.debug("loaded custom config", { path: Flag.OPENCODE_CONFIG })
        }

        if (!Flag.OPENCODE_DISABLE_PROJECT_CONFIG) {
          for (const file of yield* ConfigPaths.files("opencode", ctx.directory, ctx.worktree).pipe(Effect.orDie)) {
            yield* merge(file, yield* loadFile(file, authEnv), "local")
          }
        }

        result.agent = result.agent || {}
        result.mode = result.mode || {}
        result.plugin = result.plugin || []

        const directories = yield* ConfigPaths.directories(ctx.directory, ctx.worktree)

        if (Flag.OPENCODE_CONFIG_DIR) {
          log.debug("loading config from OPENCODE_CONFIG_DIR", { path: Flag.OPENCODE_CONFIG_DIR })
        }

        const deps: Fiber.Fiber<void>[] = []

        for (const dir of directories) {
          if (dir.endsWith(".opencode") || dir === Flag.OPENCODE_CONFIG_DIR) {
            for (const file of ["opencode.json", "opencode.jsonc"]) {
              const source = path.join(dir, file)
              log.debug(`loading config from ${source}`)
              yield* merge(source, yield* loadFile(source, authEnv))
              result.agent ??= {}
              result.mode ??= {}
              result.plugin ??= []
            }
          }

          yield* ensureGitignore(dir).pipe(Effect.orDie)

          const dep = yield* npmSvc
            .install(dir, {
              add: [
                {
                  name: "@opencode-ai/plugin",
                  version: InstallationLocal ? undefined : InstallationVersion,
                },
              ],
            })
            .pipe(
              Effect.exit,
              Effect.tap((exit) =>
                Exit.isFailure(exit)
                  ? Effect.sync(() => {
                      log.warn("background dependency install failed", { dir, error: String(exit.cause) })
                    })
                  : Effect.void,
              ),
              Effect.asVoid,
              Effect.forkDetach,
            )
          deps.push(dep)

          result.command = mergeDeep(result.command ?? {}, yield* Effect.promise(() => ConfigCommand.load(dir)))
          result.agent = mergeDeep(result.agent ?? {}, yield* Effect.promise(() => ConfigAgent.load(dir)))
          result.agent = mergeDeep(result.agent ?? {}, yield* Effect.promise(() => ConfigAgent.loadMode(dir)))
          // Auto-discovered plugins under `.opencode/plugin(s)` are already local files, so ConfigPlugin.load
          // returns normalized Specs and we only need to attach origin metadata here.
          const list = yield* Effect.promise(() => ConfigPlugin.load(dir))
          yield* mergePluginOrigins(dir, list)
        }

        if (process.env.OPENCODE_CONFIG_CONTENT) {
          const source = "OPENCODE_CONFIG_CONTENT"
          const next = yield* loadConfig(process.env.OPENCODE_CONFIG_CONTENT, {
            dir: ctx.directory,
            source,
          })
          yield* merge(source, next, "local")
          log.debug("loaded custom config from OPENCODE_CONFIG_CONTENT")
        }

        const activeAccount = Option.getOrUndefined(
          yield* accountSvc.active().pipe(Effect.catch(() => Effect.succeed(Option.none()))),
        )
        if (activeAccount?.active_org_id) {
          const accountID = activeAccount.id
          const orgID = activeAccount.active_org_id
          const url = activeAccount.url
          yield* Effect.gen(function* () {
            const [configOpt, tokenOpt] = yield* Effect.all(
              [accountSvc.config(accountID, orgID), accountSvc.token(accountID)],
              { concurrency: 2 },
            )
            if (Option.isSome(tokenOpt)) {
              process.env["OPENCODE_CONSOLE_TOKEN"] = tokenOpt.value
              yield* env.set("OPENCODE_CONSOLE_TOKEN", tokenOpt.value)
            }

            if (Option.isSome(configOpt)) {
              const source = `${url}/api/config`
              const next = yield* loadConfig(JSON.stringify(configOpt.value), {
                dir: path.dirname(source),
                source,
              })
              for (const providerID of Object.keys(next.provider ?? {})) {
                consoleManagedProviders.add(providerID)
              }
              yield* merge(source, next, "global")
            }
          }).pipe(
            Effect.withSpan("Config.loadActiveOrgConfig"),
            Effect.catch((err) => {
              log.debug("failed to fetch remote account config", {
                error: err instanceof Error ? err.message : String(err),
              })
              return Effect.void
            }),
          )
        }

        const managedDir = ConfigManaged.managedConfigDir()
        if (existsSync(managedDir)) {
          for (const file of ["opencode.json", "opencode.jsonc"]) {
            const source = path.join(managedDir, file)
            yield* merge(source, yield* loadFile(source), "global")
          }
        }

        // macOS managed preferences (.mobileconfig deployed via MDM) override everything
        const managed = yield* Effect.promise(() => ConfigManaged.readManagedPreferences())
        if (managed) {
          result = mergeConfigConcatArrays(
            result,
            yield* loadConfig(managed.text, {
              dir: path.dirname(managed.source),
              source: managed.source,
            }),
          )
        }

        for (const [name, mode] of Object.entries(result.mode ?? {})) {
          result.agent = mergeDeep(result.agent ?? {}, {
            [name]: {
              ...mode,
              mode: "primary" as const,
            },
          })
        }

        if (Flag.OPENCODE_PERMISSION) {
          try {
            result.permission = mergeDeep(result.permission ?? {}, JSON.parse(Flag.OPENCODE_PERMISSION))
          } catch (err) {
            log.warn("OPENCODE_PERMISSION contains invalid JSON, skipping", { err })
          }
        }

        if (result.tools) {
          const perms: Record<string, ConfigPermissionV1.Action> = {}
          for (const [tool, enabled] of Object.entries(result.tools)) {
            const action: ConfigPermissionV1.Action = enabled ? "allow" : "deny"
            if (tool === "write" || tool === "edit" || tool === "patch") {
              perms.edit = action
              continue
            }
            perms[tool] = action
          }
          result.permission = mergeDeep(perms, result.permission ?? {})
        }

        if (!result.username) {
          try {
            result.username = os.userInfo().username || "user"
          } catch (err) {
            log.warn("failed to read system username, using fallback", { err })
            result.username = "user"
          }
        }

        if (result.autoshare === true && !result.share) {
          result.share = "auto"
        }

        if (Flag.OPENCODE_DISABLE_AUTOCOMPACT) {
          result.compaction = { ...result.compaction, auto: false }
        }
        if (Flag.OPENCODE_DISABLE_PRUNE) {
          result.compaction = { ...result.compaction, prune: false }
        }

        // Argus's optional external capabilities are registered through the
        // same MCP map as any user-configured server. Twinjar and RadioChron
        // are enabled by default in Argus mode; an explicit entry or
        // `{ enabled: false }` toggle still wins, and a missing binary/server
        // never blocks startup (the MCP layer isolates per-server failures).
        const argusMode = process.env.ARGUS_MODE === "1"
        result.mcp = applyArgusDefaultMcpServers(result.mcp as any, argusMode) as any
        result.mcp = applyArgusRadiochronDefaultMcpServer(result.mcp as any, argusMode) as any
        result.mcp = applyArgusMcpadDefaultMcpServer(result.mcp as any, argusMode) as any
        result.mcp = applyArgusPentesterDefaultMcpServer(result.mcp as any, argusMode) as any

        return {
          config: result,
          directories,
          deps,
          consoleState: {
            consoleManagedProviders: Array.from(consoleManagedProviders),
            activeOrgName,
            switchableOrgCount: 0,
          },
        }
      },
      Effect.provideService(FSUtil.Service, fs),
    )

    // The cache keeps the typed failure so `getOrFail` can report it; `get` and the
    // other accessors collapse it once, through `fatalConfig`.
    const state = yield* InstanceState.make<State, ConfigLoadError.LoadError>(
      Effect.fn("Config.state")(function* (ctx) {
        return yield* loadInstanceState(ctx).pipe(
          // Only configuration failures stay typed. Anything else raised while loading
          // (filesystem errors, bugs) keeps its previous fatal-defect behaviour rather
          // than becoming an ordinary, apparently recoverable configuration error.
          Effect.catch((error) =>
            error instanceof ConfigLoadError.LoadError ? Effect.fail(error) : Effect.die(error),
          ),
        )
      }),
    )

    const getOrFail = Effect.fn("Config.getOrFail")(function* () {
      return yield* InstanceState.use(state, (s) => s.config)
    })

    const get = Effect.fn("Config.get")(function* () {
      return yield* fatalConfig(getOrFail())
    })

    const directories = Effect.fn("Config.directories")(function* () {
      return yield* fatalConfig(InstanceState.use(state, (s) => s.directories))
    })

    const getConsoleState = Effect.fn("Config.getConsoleState")(function* () {
      return yield* fatalConfig(InstanceState.use(state, (s) => s.consoleState))
    })

    const waitForDependencies = Effect.fn("Config.waitForDependencies")(function* () {
      yield* fatalConfig(
        InstanceState.useEffect(state, (s) =>
          Effect.forEach(s.deps, Fiber.join, { concurrency: "unbounded" }).pipe(Effect.asVoid),
        ),
      )
    })

    const update = Effect.fn("Config.update")(function* (config: Info) {
      const dir = yield* InstanceState.directory
      const file = path.join(dir, "config.json")
      const existing = yield* fatalConfig(loadFile(file))
      yield* fs
        .writeFileString(file, JSON.stringify(mergeDeep(writable(existing), writable(config)), null, 2))
        .pipe(Effect.orDie)
    })

    const invalidate = Effect.fn("Config.invalidate")(function* () {
      yield* invalidateGlobal
      // The resolved configuration is cached per instance, so clearing only the global
      // effect left `get()` returning stale values (including a cached failure) after a
      // config file changed. Invalidate both so the documented reload actually reloads.
      // Outside an instance scope there is nothing cached to clear, so skip it rather
      // than failing on a missing instance context.
      if (!(yield* InstanceRef)) return
      yield* InstanceState.invalidate(state)
    })

    const updateGlobal = Effect.fn("Config.updateGlobal")(function* (config: Info) {
      const file = globalConfigFile()
      const before = (yield* readConfigFile(file)) ?? "{}"
      const patch = writableGlobal(config)

      // `updateGlobal` is also a direct schema-validation path: it validates the file it
      // is about to rewrite. Route it through the same typed boundary so a syntax or
      // schema error is reported safely instead of surfacing as a bare defect.
      const parse = (text: string) =>
        classifyConfig("jsonc", file, Effect.sync(() => ConfigParse.jsonc(text, file))).pipe(
          Effect.flatMap((parsed) =>
            classifyConfig("schema", file, Effect.sync(() => ConfigParse.schema(ConfigV1.Info, parsed, file))),
          ),
        )

      let next: Info
      let changed: boolean
      if (!file.endsWith(".jsonc")) {
        const existing = yield* fatalConfig(parse(before))
        const merged = mergeDeep(writable(existing), patch)
        const serialized = JSON.stringify(merged, null, 2)
        changed = serialized !== before
        if (changed) yield* fs.writeFileString(file, serialized).pipe(Effect.orDie)
        next = merged
      } else {
        const updated = patchJsonc(before, patch)
        next = yield* fatalConfig(parse(updated))
        changed = updated !== before
        if (changed) yield* fs.writeFileString(file, updated).pipe(Effect.orDie)
      }

      if (changed) yield* invalidate()
      return { info: next, changed }
    })

    return Service.of({
      get,
      getOrFail,
      getGlobal,
      getConsoleState,
      update,
      updateGlobal,
      invalidate,
      directories,
      waitForDependencies,
    })
  }),
)

export const defaultLayer = layer.pipe(
  Layer.provide(EffectFlock.defaultLayer),
  Layer.provide(FSUtil.defaultLayer),
  Layer.provide(Env.defaultLayer),
  Layer.provide(Auth.defaultLayer),
  Layer.provide(Account.defaultLayer),
  Layer.provide(Npm.defaultLayer),
  Layer.provide(FetchHttpClient.layer),
)

export * as Config from "./config"
