/**
 * Argus Settings Registry
 *
 * The declarative list of settings the interactive /config overlay exposes,
 * how each value resolves across configuration sources, and the writer that
 * persists a change.
 *
 * Only settings that change actual runtime behaviour are listed. Each entry
 * says where the runtime reads it, so a setting whose consumer disappears
 * fails to compile rather than silently becoming an editable no-op.
 *
 * Precedence (highest to lowest), matching feature-flags.ts and the docs:
 *   1. CLI overrides
 *   2. Environment variables
 *   3. Project config (./argus.config.yaml)
 *   4. User config (~/.argus/config.yaml)
 *   5. Built-in defaults
 *
 * `storage.encryption.enabled` is the one documented exception: EngagementStore
 * resolves project over user for it, so the overlay reports the same order.
 */
import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "fs"
import { randomBytes } from "crypto"
import { dirname, join, resolve } from "path"
import { parseDocument, type Document } from "yaml"
import { Feature, isAutonomousMode, parseEnvBoolean } from "./feature-flags"
import { projectConfigPath, userConfigPath } from "./paths"
import { Confidence } from "../shared/types"
import { SCOPE_MODE_ENV_VAR, ALLOWED_TARGETS_ENV_VAR, BLOCKED_TARGETS_ENV_VAR } from "../shared/target-validator"
import { ConfigLoader } from "./loader"
import type { Parsed } from "./loader"

export type ConfigScope = "user" | "project"

export type ConfigSource = "default" | "user" | "project" | "environment" | "cli"

/** Display names for a source badge, in the overlay's short form. */
export const SOURCE_LABELS: Record<ConfigSource, string> = {
  default: "DEFAULT",
  user: "USER",
  project: "PROJECT",
  environment: "ENVIRONMENT",
  cli: "CLI",
}

export interface SettingChoice {
  /** Stable token written to YAML and reported by the runtime. */
  value: string
  /** How the overlay renders the value, e.g. "ON" or "ALLOWLIST". */
  label: string
}

export interface SettingResolution {
  /** The value in effect once every source is applied. */
  value: string
  /** Where that value came from. */
  source: ConfigSource
  /** Where the value would come from if `source` were removed (precedence below it). */
  inheritedSource: ConfigSource
}

export interface SettingDefinition {
  /** Dotted configuration key, e.g. "features.approval_gates". */
  id: string
  /** Group heading in the overlay. */
  category: string
  label: string
  description: string
  choices: SettingChoice[]
  defaultValue: string
  /**
   * Read the effective value from the in-process overrides (environment or
   * CLI). Returns undefined when no override is present.
   */
  env?: () => { value: string; source: ConfigSource } | undefined
  /**
   * Value used when no file or explicit env/CLI override sets the setting.
   * Lets a legacy runtime flag (for example a worker's ARGUS_FF_* variable)
   * seed the effective value without making the row read-only, so saving a
   * config file value still overrides it.
   */
  fallback?: () => string | undefined
  /** A change to this value can weaken target-scope enforcement. */
  securitySensitive?: boolean
  /** When the change takes effect in the running process. */
  effect: "hot" | "next-engagement" | "next-process"
}

const ON_OFF: SettingChoice[] = [
  { value: "true", label: "ON" },
  { value: "false", label: "OFF" },
]

const ENABLED_DISABLED: SettingChoice[] = [
  { value: "true", label: "ENABLED" },
  { value: "false", label: "DISABLED" },
]

const SCOPE_MODES: SettingChoice[] = [
  { value: "allowlist", label: "ALLOWLIST (default, fail-closed)" },
  { value: "warn", label: "WARN (legacy; does not authorize)" },
  { value: "open", label: "OPEN (legacy; does not authorize)" },
]

const GIT_HOST_POLICIES: SettingChoice[] = [
  { value: "allowlist", label: "ALLOWLIST" },
  { value: "allow_all", label: "ALLOW ALL" },
]

const CAPTURE_THRESHOLDS: SettingChoice[] = [
  { value: "LOW", label: "LOW" },
  { value: "MEDIUM", label: "MEDIUM" },
  { value: "HIGH", label: "HIGH" },
  { value: "VERIFIED", label: "VERIFIED" },
  { value: "CONFIRMED", label: "CONFIRMED" },
]

const DELEGATION_DEPTHS: SettingChoice[] = Array.from({ length: 11 }, (_, depth) => ({
  value: String(depth),
  label: depth === 1 ? "1 LEVEL" : `${depth} LEVELS`,
}))

const DELEGATION_CHILDREN: SettingChoice[] = Array.from({ length: 20 }, (_, index) => {
  const count = index + 1
  return { value: String(count), label: count === 1 ? "1 CHILD" : `${count} CHILDREN` }
})

const RETENTION_DAYS: SettingChoice[] = [7, 14, 30, 60, 90, 180, 365].map((days) => ({
  value: String(days),
  label: `${days} DAYS`,
}))

const ENGAGEMENT_SIZE_MB: SettingChoice[] = [100, 250, 500, 1000, 2000, 5000].map((mb) => ({
  value: String(mb),
  label: `${mb} MB`,
}))

/** The environment variable feature-flags.ts reads for a feature. */
function featureEnvVar(feature: Feature): string {
  return `ARGUS_FEATURE_${feature.toUpperCase()}`
}

/** A feature flag overridden by ARGUS_FEATURE_<NAME>, with the autonomous profile below it. */
function featureEnv(feature: Feature): SettingDefinition["env"] {
  return () => {
    const parsed = parseEnvBoolean(process.env[featureEnvVar(feature)])
    if (parsed !== undefined) {
      return { value: String(parsed), source: "environment" }
    }
    const isAutonomous = isAutonomousMode()
    if (!isAutonomous) return undefined
    const profileFeatures = [
      Feature.WORKFLOW_REGISTRY,
      Feature.ENGAGEMENT_STORE,
      Feature.APPROVAL_GATES,
      Feature.LLM_FINDING_ANALYSIS,
    ]
    if (!profileFeatures.includes(feature)) return undefined
    return { value: "true", source: "environment" }
  }
}

function scopeModeEnv(): { value: string; source: ConfigSource } | undefined {
  const raw = process.env[SCOPE_MODE_ENV_VAR]?.trim()
  if (!raw) return undefined
  // target-validator resolves the mode verbatim; surface an unknown spelling
  // as-is so the overlay never claims a value the enforcer would not see.
  return { value: raw.toLowerCase(), source: "environment" }
}

function targetListEnv(name: string): { value: string; source: ConfigSource } | undefined {
  const raw = process.env[name]?.trim()
  if (!raw) return undefined
  return { value: raw.split(/[\s,]+/).filter(Boolean).join(", "), source: "environment" }
}

/**
 * A worker feature switch (ARGUS_FF_*), read as a default when no config file
 * or ARGUS_FEATURE_* override decides. A deployment that already sets the
 * worker variable keeps that behaviour on upgrade, while a value saved from
 * /config still wins.
 */
function workerFlagFallback(envName: string): () => string | undefined {
  return () => {
    const parsed = parseEnvBoolean(process.env[envName])
    return parsed === undefined ? undefined : String(parsed)
  }
}

/**
 * Every editable setting, in display order within each category.
 *
 * Only entries with a real runtime consumer belong here. `workflow_registry`,
 * `engagement_store` and `encryption_at_rest` are deliberately absent: their
 * Feature enum members are accepted in YAML and on the CLI for compatibility,
 * but nothing in the runtime branches on them, so an editable control would
 * promise a change that never happens. Encryption is controlled by
 * `storage.encryption.enabled` below, which EngagementStore reads.
 *
 * The remaining entries mirror the fields of ArgusConfigSchema.
 */
export const SETTINGS: SettingDefinition[] = [
  {
    id: `features.${Feature.SPEC_SELF_LEARNING}`,
    category: "SPEC",
    label: "SPEC self-learning",
    description: "Learn reusable procedures from verified engagements and recall them in later runs",
    choices: ENABLED_DISABLED,
    defaultValue: "true",
    env: featureEnv(Feature.SPEC_SELF_LEARNING),
    fallback: workerFlagFallback("ARGUS_FF_SPEC_SELF_LEARNING"),
    effect: "next-engagement",
  },
  {
    id: `features.${Feature.INCREMENTAL_INTELLIGENCE}`,
    category: "INTELLIGENCE",
    label: "Incremental Intelligence",
    description: "Recall verified cross-engagement intelligence (new collection requires SPEC self-learning)",
    choices: ENABLED_DISABLED,
    defaultValue: "true",
    env: featureEnv(Feature.INCREMENTAL_INTELLIGENCE),
    fallback: workerFlagFallback("ARGUS_FF_INCREMENTAL_INTELLIGENCE"),
    effect: "next-engagement",
  },
  {
    id: `features.${Feature.LLM_FINDING_ANALYSIS}`,
    category: "FEATURES",
    label: "LLM finding analysis",
    description: "Use the LLM to analyze and enrich findings",
    choices: ON_OFF,
    defaultValue: "true",
    env: featureEnv(Feature.LLM_FINDING_ANALYSIS),
    effect: "next-engagement",
  },
  {
    id: `features.${Feature.DETERMINISTIC_FALLBACK}`,
    category: "FEATURES",
    label: "Deterministic fallback",
    description: "Fall back to deterministic analysis when no LLM key is available",
    choices: ON_OFF,
    defaultValue: "true",
    env: featureEnv(Feature.DETERMINISTIC_FALLBACK),
    effect: "next-engagement",
  },
  {
    id: `features.${Feature.APPROVAL_GATES}`,
    category: "FEATURES",
    label: "Approval gates",
    description: "Ask before destructive actions",
    choices: ON_OFF,
    defaultValue: "true",
    env: featureEnv(Feature.APPROVAL_GATES),
    securitySensitive: true,
    effect: "next-engagement",
  },
  {
    id: "evidence.capture_har",
    category: "EVIDENCE",
    label: "HAR capture",
    description: "Record HTTP archives alongside evidence",
    choices: ON_OFF,
    defaultValue: "false",
    effect: "next-engagement",
  },
  {
    id: "evidence.capture_video",
    category: "EVIDENCE",
    label: "Video capture",
    description: "Record browser video for captured evidence",
    choices: ON_OFF,
    defaultValue: "false",
    effect: "next-engagement",
  },
  {
    id: "evidence.capture_threshold",
    category: "EVIDENCE",
    label: "Capture threshold",
    description: "Minimum confidence before evidence is captured",
    choices: CAPTURE_THRESHOLDS,
    defaultValue: "HIGH",
    effect: "next-engagement",
  },
  {
    id: "evidence.retention_days",
    category: "EVIDENCE",
    label: "Retention",
    description: "Prune evidence older than this for completed engagements",
    choices: RETENTION_DAYS,
    defaultValue: "30",
    effect: "next-engagement",
  },
  {
    id: "evidence.max_engagement_size_mb",
    category: "EVIDENCE",
    label: "Size limit",
    description: "Maximum evidence size per engagement",
    choices: ENGAGEMENT_SIZE_MB,
    defaultValue: "500",
    effect: "next-engagement",
  },

  {
    id: "security.scope.mode",
    category: "SECURITY",
    label: "Scope enforcement",
    description: "Scope enforcement mode. Only 'allowlist' is an authorization mode; legacy warn/open values are parsed but still fail closed.",
    choices: SCOPE_MODES,
    defaultValue: "allowlist",
    env: scopeModeEnv,
    securitySensitive: true,
    effect: "next-engagement",
  },
  {
    id: "security.scope.allowed_targets",
    category: "SECURITY",
    label: "Allowed targets",
    description: "Comma-separated host/glob allowlist (empty = none)",
    choices: [{ value: "", label: "NONE" }],
    defaultValue: "",
    env: () => targetListEnv(ALLOWED_TARGETS_ENV_VAR),
    securitySensitive: true,
    effect: "next-engagement",
  },
  {
    id: "security.scope.blocked_targets",
    category: "SECURITY",
    label: "Blocked targets",
    description: "Comma-separated host/glob denylist (always rejected)",
    choices: [{ value: "", label: "NONE" }],
    defaultValue: "",
    env: () => targetListEnv(BLOCKED_TARGETS_ENV_VAR),
    securitySensitive: true,
    effect: "next-engagement",
  },
  {
    id: "security.scope.git_host_policy",
    category: "SECURITY",
    label: "Git host policy",
    description: "Whether git remotes must be on the known-host allowlist",
    choices: GIT_HOST_POLICIES,
    defaultValue: "allowlist",
    securitySensitive: true,
    effect: "next-engagement",
  },

  {
    id: "delegation.max_depth",
    category: "DELEGATION",
    label: "Max delegation depth",
    description: "Maximum recursive subagent depth from the root agent (0 = no delegation)",
    choices: DELEGATION_DEPTHS,
    defaultValue: "3",
    env: () => {
      const raw = process.env.ARGUS_DELEGATION_MAX_DEPTH?.trim()
      return raw ? { value: raw, source: "environment" as ConfigSource } : undefined
    },
    effect: "next-engagement",
  },
  {
    id: "delegation.max_direct_children",
    category: "DELEGATION",
    label: "Max direct children",
    description: "Maximum direct children each individual agent may create",
    choices: DELEGATION_CHILDREN,
    defaultValue: "5",
    env: () => {
      const raw = process.env.ARGUS_DELEGATION_MAX_DIRECT_CHILDREN?.trim()
      return raw ? { value: raw, source: "environment" as ConfigSource } : undefined
    },
    effect: "next-engagement",
  },
  {
    id: "storage.encryption.enabled",
    category: "STORAGE",
    label: "Encryption at rest",
    description: "Encrypt engagement databases and evidence files",
    choices: ENABLED_DISABLED,
    defaultValue: "true",
    securitySensitive: true,
    effect: "next-process",
  },
]

/** Overlay categories in display order. */
export const SETTING_CATEGORIES = ["SPEC", "INTELLIGENCE", "FEATURES", "EVIDENCE", "DELEGATION", "SECURITY", "STORAGE"] as const

/** Settings that hold a free-form comma-separated list rather than fixed choices. */
export function isListSetting(setting: SettingDefinition): boolean {
  return setting.id.endsWith("_targets")
}

/**
 * Split a typed list into entries. Comma, whitespace and newline all separate,
 * matching how TargetValidator reads the environment variables.
 */
export function parseListInput(input: string): string[] {
  return input
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
}

/**
 * Validate list entries as hostnames or the glob patterns the scope matcher
 * supports (`*`, `*.example.com`, `example.*`). Returns an error message for
 * the first invalid entry, so the editor can refuse it instead of writing a
 * pattern the matcher would never satisfy.
 */
export function validateListEntries(entries: string[]): string | undefined {
  for (const entry of entries) {
    const globbed = entry.replace(/\*/g, "wildcard")
    if (!/^[a-zA-Z0-9._:-]+$/.test(globbed)) {
      return `"${entry}" is not a hostname or supported glob (*, *.example.com, example.*)`
    }
    if ((entry.match(/\*/g) ?? []).length > 1) {
      return `"${entry}" has more than one wildcard`
    }
  }
  return undefined
}

/**
 * Read the raw value a scope's YAML file stores for a setting.
 * Returns undefined when the scope has no entry.
 */
export function readScopeValue(setting: SettingDefinition, scope: ConfigScope, configPath?: string): string | undefined {
  const config = ConfigLoader.readRaw(configPath ?? scopePath(scope))
  return readFromConfig(setting, config)
}

function readFromConfig(setting: SettingDefinition, config: Parsed): string | undefined {
  if (setting.id.startsWith("features.")) {
    const key = setting.id.slice("features.".length)
    const value = config.features?.[key]
    return value === undefined ? undefined : String(value)
  }

  const segments = setting.id.split(".")
  let node: unknown = config
  for (const segment of segments) {
    if (node === null || typeof node !== "object") return undefined
    node = (node as Record<string, unknown>)[segment]
  }
  if (node === undefined || node === null) return undefined
  if (Array.isArray(node)) return node.join(", ")
  // The loader normalises capture_threshold to a numeric Confidence; show its name.
  if (setting.id === "evidence.capture_threshold" && typeof node === "number") {
    return Confidence[node] ?? String(node)
  }
  return String(node)
}

/** Absolute path of a scope's configuration file (resolved by config/paths). */
export function scopePath(scope: ConfigScope): string {
  return scope === "user" ? userConfigPath() : projectConfigPath()
}

/**
 * Resolve a setting's effective value and where it came from:
 * env override > project config > user config > default.
 *
 * That is the order TargetValidator and FeatureFlags actually read the files
 * in. `scope` is only the file the overlay would edit; the effective value is
 * global, so a value saved in the project scope still reports PROJECT even
 * while the user scope is selected.
 */
export function resolveSetting(
  setting: SettingDefinition,
  configPaths?: { user?: string; project?: string },
): SettingResolution {
  const userConfig = ConfigLoader.readRaw(configPaths?.user ?? scopePath("user"))
  const projectConfig = ConfigLoader.readRaw(configPaths?.project ?? scopePath("project"))
  const userValue = readFromConfig(setting, userConfig)
  const projectValue = readFromConfig(setting, projectConfig)

  const fromFiles: SettingResolution = (() => {
    if (projectValue !== undefined) {
      return { value: projectValue, source: "project", inheritedSource: userValue !== undefined ? "user" : "default" }
    }
    if (userValue !== undefined) return { value: userValue, source: "user", inheritedSource: "default" }
    const fallback = setting.fallback?.()
    return {
      value: fallback ?? setting.defaultValue,
      source: "default",
      inheritedSource: "default",
    }
  })()

  const override = setting.env?.()
  if (!override) return fromFiles
  return { value: override.value, source: override.source, inheritedSource: fromFiles.source }
}

/**
 * Whether the overlay can edit this setting in `scope`: an environment or CLI
 * override wins over every file, so file edits would have no effect.
 */
export function isReadOnlyInScope(resolution: SettingResolution): boolean {
  return resolution.source === "environment" || resolution.source === "cli"
}

/** The next choice for a setting, wrapping around. */
export function cycleChoice(setting: SettingDefinition, current: string, direction: 1 | -1): string {
  const values = setting.choices.map((choice) => choice.value)
  const index = values.indexOf(current)
  if (index === -1) return direction === 1 ? values[0] : values[values.length - 1]
  return values[(index + direction + values.length) % values.length]
}

/** Render a stored value using the setting's display label when one exists. */
export function displayValue(setting: SettingDefinition, value: string): string {
  const choice = setting.choices.find((candidate) => candidate.value === value)
  if (choice) return choice.label
  if (value === "") return "NONE"
  return value.toUpperCase()
}

export class ConfigWriteError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ConfigWriteError"
  }
}

export interface WriteResult {
  path: string
  /** True when the entry actually changed; false when the file already held it. */
  changed: boolean
}

/**
 * Persist one setting into a scope's configuration file.
 *
 * - Edits the YAML Document, so unrelated entries and comments survive.
 * - Writes a sibling temp file then renames it, so a crash cannot leave a
 *   half-written config.
 * - User config ends up 0o600 in a 0o700 directory.
 * - Refuses dotenv/credentials files: those hold secrets the overlay must
 *   never rewrite.
 */
export function writeSetting(
  setting: SettingDefinition,
  scope: ConfigScope,
  value: string,
  configPath?: string,
): WriteResult {
  const path = resolve(configPath ?? scopePath(scope))
  if (/\.env$|(^|[\\/])\.env|credentials/i.test(path)) {
    throw new ConfigWriteError(`Refusing to write configuration to ${path} (credentials/environment file)`)
  }
  assertNoSymlinkedPath(path)

  // Serialize the whole read-modify-write across processes. The former
  // compare-before-rename retry still had a window between its final read
  // and rename where another process could publish a different document and
  // then be overwritten. The lock removes that window for cooperating Argus
  // writers; the atomic rename still prevents a partial destination file if
  // a non-cooperating writer or crash intervenes.
  const release = acquireConfigWriteLock(path)
  try {
    assertNoSymlinkedPath(path)
    const previous = existsSync(path) ? readFileSync(path, "utf-8") : undefined
    const document = previous === undefined ? parseDocument("") : parseDocumentChecked(previous, path)
    document.setIn(setting.id.split("."), parseSettingValue(setting, value))
    assertDocumentValid(document, path)

    const contents = document.toString()
    if (previous === contents) return { path, changed: false }

    atomicWrite(path, contents, scope === "user")
    return { path, changed: true }
  } finally {
    release()
  }
}

const CONFIG_WRITE_LOCK_STALE_MS = 30_000
const CONFIG_WRITE_LOCK_TIMEOUT_MS = 10_000

function assertNoSymlinkedPath(path: string): void {
  const absolute = resolve(path)
  const segments = absolute.split(/[\\/]+/).filter(Boolean)
  let current = absolute.startsWith("\\") ? "\\\\" : "/"
  for (const segment of segments) {
    current = join(current, segment)
    const stat = lstatSync(current, { throwIfNoEntry: false })
    if (!stat) return
    if (stat.isSymbolicLink()) {
      throw new ConfigWriteError(`Refusing to write through the symlink at ${current}`)
    }
  }
}

function acquireConfigWriteLock(path: string): () => void {
  const directory = dirname(path)
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  assertNoSymlinkedPath(directory)
  // One deterministic lock per destination. Random per-process lock names
  // cannot serialize writers: a contender could create and "acquire" its own
  // differently named lock while another process held its own. mkdir is the
  // compare-and-create primitive; an existing directory means a live/stale
  // owner must be handled.
  const lockPath = join(directory, ".argus-config-write.lock")
  const deadline = Date.now() + CONFIG_WRITE_LOCK_TIMEOUT_MS

  while (true) {
    try {
      mkdirSync(lockPath, { mode: 0o700 })
      const ownerPath = join(lockPath, "owner")
      const fd = openSync(ownerPath, "wx", 0o600)
      try {
        writeFileSync(fd, `${process.pid}\n${new Date().toISOString()}\n`)
      } finally {
        closeSync(fd)
      }
      let released = false
      return () => {
        if (released) return
        released = true
        try {
          rmSync(lockPath, { recursive: true, force: true })
        } catch {
          // Lock cleanup is best-effort; stale-lock recovery handles leftovers.
        }
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new ConfigWriteError(`Could not lock configuration at ${path}: ${(err as Error).message}`)
      }
    }

    removeStaleConfigLock(lockPath)
    if (Date.now() >= deadline) {
      throw new ConfigWriteError(
        `Could not save configuration to ${path}: another Argus process is still writing it after ${CONFIG_WRITE_LOCK_TIMEOUT_MS}ms`,
      )
    }
    Bun.sleepSync(10)
  }
}

function removeStaleConfigLock(lockPath: string): void {
  try {
    const stat = lstatSync(lockPath, { throwIfNoEntry: false })
    if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) return
    if (Date.now() - stat.mtimeMs <= CONFIG_WRITE_LOCK_STALE_MS) return

    // Atomically claim abandonment by renaming the stale directory aside.
    // Only the process that wins the rename removes it; contenders that lose
    // simply retry acquisition against whatever lock follows.
    const stalePath = `${lockPath}.stale-${process.pid}-${randomBytes(4).toString("hex")}`
    try {
      renameSync(lockPath, stalePath)
    } catch {
      return
    }
    rmSync(stalePath, { recursive: true, force: true })
  } catch {
    // Another writer may have released or reclaimed it first.
  }
}

/** Parse the stored token for a setting into the YAML shape (boolean, number, list, string). */
function parseSettingValue(setting: SettingDefinition, value: string): unknown {
  if (setting.choices.some((choice) => choice.value === "true" || choice.value === "false")) {
    return value === "true"
  }
  if (isListSetting(setting)) {
    return value
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean)
  }
  if (
    setting.id === "evidence.retention_days" ||
    setting.id === "evidence.max_engagement_size_mb" ||
    setting.id === "delegation.max_depth" ||
    setting.id === "delegation.max_direct_children"
  ) {
    return Number(value)
  }
  return value
}

function parseDocumentChecked(contents: string, path: string): Document {
  const document = parseDocument(contents)
  if (document.errors.length > 0) {
    throw new ConfigWriteError(`Could not parse ${path}: ${document.errors[0]?.message ?? "invalid YAML"}`)
  }
  return document
}

/**
 * Validate the edited tree with the same schemas the loader uses before it is
 * written, so an invalid value can never reach disk.
 */
function assertDocumentValid(document: Document, path: string): void {
  try {
    ConfigLoader.parse(document.toJS())
  } catch (err) {
    throw new ConfigWriteError(`Invalid configuration for ${path}: ${(err as Error).message}`)
  }
}

/** Write via a sibling temp file + rename; the destination is never partial. */
function atomicWrite(path: string, contents: string, privateFile: boolean): void {
  const directory = dirname(path)
  const mode = privateFile ? 0o600 : 0o644
  try {
    if (!existsSync(directory)) {
      mkdirSync(directory, { recursive: true, mode: privateFile ? 0o700 : 0o755 })
    } else if (privateFile) {
      // An existing user config directory may predate the private default;
      // tighten it, never loosen it.
      const current = statSync(directory).mode & 0o777
      if ((current & 0o077) !== 0) chmodSync(directory, 0o700)
    }

    // O_EXCL creation: a temp name that already exists (e.g. a planted file)
    // is never followed or truncated.
    let fd: number | undefined
    let tmpPath: string | undefined
    try {
      for (let attempt = 0; fd === undefined; attempt++) {
        if (attempt >= 10) throw new Error("could not create a unique temporary file")
        const candidate = join(
          directory,
          `.${process.pid}.${Date.now()}.${randomBytes(6).toString("hex")}.config.yaml.tmp`,
        )
        try {
          fd = openSync(candidate, "wx", mode)
          tmpPath = candidate
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err
        }
      }
      writeFileSync(fd, contents)
      closeSync(fd)
      fd = undefined
      // tmpPath is set whenever fd was opened; the loop only exits with one.
      renameSync(tmpPath!, path)
    } catch (err) {
      if (fd !== undefined) closeSync(fd)
      if (tmpPath) rmSync(tmpPath, { force: true })
      throw err
    }
    if (privateFile) chmodSync(path, 0o600)
  } catch (err) {
    throw new ConfigWriteError(`Could not save configuration to ${path}: ${(err as Error).message}`)
  }
}

/**
 * Re-read a saved setting and confirm the file holds what was written.
 * The overlay only reports a save after this check passes.
 */
export function verifyWritten(setting: SettingDefinition, scope: ConfigScope, value: string, configPath?: string): boolean {
  const stored = readScopeValue(setting, scope, configPath)
  if (stored === undefined) return false
  const expected = setting.id === "security.scope.allowed_targets" || setting.id === "security.scope.blocked_targets"
    ? value.split(",").map((entry) => entry.trim()).filter(Boolean).join(", ")
    : value
  return stored === expected
}

/**
 * Refresh in-process caches after a save so settings that are read lazily are
 * reflected immediately. Settings frozen at run start still need a new run.
 */
export async function refreshRuntimeConfig(): Promise<void> {
  const { resetFeatureFlags } = await import("./feature-flags")
  resetFeatureFlags()
  const { refreshTargetValidator } = await import("../shared/target-validator")
  refreshTargetValidator()
  const { invalidateLiveBrowsers } = await import("../browser/engagement-egress")
  await invalidateLiveBrowsers("the operator scope changed; live browser authorization was revoked")
  const { EngagementStore } = await import("../engagement/store")
  EngagementStore.syncEncryptionFromConfig()
}

/** Human description of when a saved setting takes effect. */
export function effectLabel(setting: SettingDefinition): string {
  if (setting.effect === "hot") return "Applied immediately."
  if (setting.effect === "next-engagement") return "Takes effect on the next engagement."
  return "Takes effect on the next Argus process."
}
