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
import { existsSync, chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "fs"
import { dirname, join } from "path"
import { parseDocument, type Document } from "yaml"
import { StoragePaths } from "../storage/paths"
import { Feature } from "./feature-flags"
import { Confidence } from "../shared/types"
import { SCOPE_MODE_ENV_VAR, ALLOWED_TARGETS_ENV_VAR, BLOCKED_TARGETS_ENV_VAR } from "../shared/target-validator"
import { ConfigLoader, type Parsed as ParsedConfig } from "./loader"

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
   * Order of the two config files when both set this key. Undefined or true
   * means project wins over user, the documented order; false reverses it for
   * a consumer that resolves user first. `storage.encryption.enabled` is the
   * one entry that sets it explicitly, because EngagementStore reads project
   * over user for it.
   */
  projectWins?: boolean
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
  { value: "warn", label: "WARN" },
  { value: "allowlist", label: "ALLOWLIST" },
  { value: "open", label: "OPEN" },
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
    const raw = process.env[featureEnvVar(feature)]
    if (raw !== undefined) {
      return { value: String(raw.toLowerCase() === "true" || raw === "1"), source: "environment" }
    }
    const autonomous = process.env["ARGUS_AUTONOMOUS"]
    const isAutonomous = autonomous?.toLowerCase() === "true" || autonomous === "1"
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
 * Every editable setting, in display order within each category.
 *
 * Feature flags come from the Feature enum so a removed flag disappears from
 * the overlay; the remaining entries mirror the fields of ArgusConfigSchema.
 */
export const SETTINGS: SettingDefinition[] = [
  {
    id: `features.${Feature.WORKFLOW_REGISTRY}`,
    category: "FEATURES",
    label: "Workflow registry",
    description: "Capability-based workflow planning",
    choices: ON_OFF,
    defaultValue: "true",
    env: featureEnv(Feature.WORKFLOW_REGISTRY),
    effect: "next-engagement",
  },
  {
    id: `features.${Feature.ENGAGEMENT_STORE}`,
    category: "FEATURES",
    label: "Engagement persistence",
    description: "Save engagements and findings to the store",
    choices: ON_OFF,
    defaultValue: "true",
    env: featureEnv(Feature.ENGAGEMENT_STORE),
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
    id: `features.${Feature.ENCRYPTION_AT_REST}`,
    category: "FEATURES",
    label: "Encryption feature flag",
    description: "Feature-flag switch for encryption at rest",
    choices: ON_OFF,
    defaultValue: "false",
    env: featureEnv(Feature.ENCRYPTION_AT_REST),
    effect: "next-process",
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
    description: "How targets outside the allowlist are treated",
    choices: SCOPE_MODES,
    defaultValue: "warn",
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
    id: "storage.encryption.enabled",
    category: "STORAGE",
    label: "Encryption at rest",
    description: "Encrypt engagement databases and evidence files",
    choices: ENABLED_DISABLED,
    defaultValue: "true",
    projectWins: true,
    securitySensitive: true,
    effect: "next-process",
  },
]

/** Overlay categories in display order. */
export const SETTING_CATEGORIES = ["FEATURES", "EVIDENCE", "SECURITY", "STORAGE"] as const

/** Settings that hold a free-form comma-separated list rather than fixed choices. */
export function isListSetting(setting: SettingDefinition): boolean {
  return setting.id.endsWith("_targets")
}

/**
 * Read the raw value a scope's YAML file stores for a setting.
 * Returns undefined when the scope has no entry.
 */
export function readScopeValue(setting: SettingDefinition, scope: ConfigScope, configPath?: string): string | undefined {
  const config = ConfigLoader.readRaw(configPath ?? scopePath(scope))
  return readFromConfig(setting, config)
}

function readFromConfig(setting: SettingDefinition, config: ParsedConfig): string | undefined {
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

/** Absolute path of a scope's configuration file. */
export function scopePath(scope: ConfigScope): string {
  if (scope === "user") return _userConfigPath ?? StoragePaths.config
  return _projectConfigPath ?? ConfigLoader.PROJECT_CONFIG_PATH
}

/**
 * Test seam: point the overlay at different files. Production never calls it;
 * `undefined` restores the real StoragePaths / project config paths.
 */
export function setConfigPaths(paths: { user?: string; project?: string }): void {
  _userConfigPath = paths.user
  _projectConfigPath = paths.project
}

let _userConfigPath: string | undefined
let _projectConfigPath: string | undefined

/**
 * Resolve a setting's effective value and where it came from:
 * env override > project config > user config > default
 * (project/user swapped for settings whose consumer prefers project, and for
 * the project scope itself, which is what a project file edit targets).
 */
export function resolveSetting(setting: SettingDefinition, configPaths?: { user?: string; project?: string }): SettingResolution {
  const userConfig = ConfigLoader.readRaw(configPaths?.user ?? scopePath("user"))
  const projectConfig = ConfigLoader.readRaw(configPaths?.project ?? scopePath("project"))
  const userValue = readFromConfig(setting, userConfig)
  const projectValue = readFromConfig(setting, projectConfig)

  const [first, firstSource, second, secondSource] = setting.projectWins === false
    ? ([userValue, "user", projectValue, "project"] as const)
    : ([projectValue, "project", userValue, "user"] as const)

  const fromFiles: SettingResolution = first !== undefined
    ? { value: first, source: firstSource, inheritedSource: second !== undefined ? secondSource : "default" }
    : second !== undefined
      ? { value: second, source: secondSource, inheritedSource: "default" }
      : { value: setting.defaultValue, source: "default", inheritedSource: "default" }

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
  const path = configPath ?? scopePath(scope)
  if (/\.env$|(^|[\\/])\.env|credentials/i.test(path)) {
    throw new ConfigWriteError(`Refusing to write configuration to ${path} (credentials/environment file)`)
  }

  const document = readDocument(path)
  const rawValue = parseSettingValue(setting, value)
  document.setIn(setting.id.split("."), rawValue)
  assertDocumentValid(document, path)

  const contents = document.toString()
  const previous = existsSync(path) ? readFileSync(path, "utf-8") : undefined
  if (previous === contents) return { path, changed: false }

  atomicWrite(path, contents, scope === "user")
  return { path, changed: true }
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
  if (setting.id === "evidence.retention_days" || setting.id === "evidence.max_engagement_size_mb") {
    return Number(value)
  }
  return value
}

function readDocument(path: string): Document {
  if (!existsSync(path)) return parseDocument("")
  let contents: string
  try {
    contents = readFileSync(path, "utf-8")
  } catch (err) {
    throw new ConfigWriteError(`Could not read ${path}: ${(err as Error).message}`)
  }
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
  try {
    if (!existsSync(directory)) mkdirSync(directory, { recursive: true, mode: privateFile ? 0o700 : 0o755 })
    // Unique per process and moment: two saves must never share a temp file.
    const tmpPath = join(directory, `.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.config.yaml.tmp`)
    try {
      writeFileSync(tmpPath, contents, { mode: privateFile ? 0o600 : 0o644 })
      renameSync(tmpPath, path)
    } catch (err) {
      rmSync(tmpPath, { force: true })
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

/** Refresh in-process caches after a save so hot settings are reflected immediately. */
export async function refreshRuntimeConfig(): Promise<void> {
  const { resetFeatureFlags } = await import("./feature-flags")
  resetFeatureFlags()
  const { EngagementStore } = await import("../engagement/store")
  EngagementStore.syncEncryptionFromConfig()
}

/** Human description of when a saved setting takes effect. */
export function effectLabel(setting: SettingDefinition): string {
  if (setting.effect === "hot") return "Applied immediately."
  if (setting.effect === "next-engagement") return "Takes effect on the next engagement."
  return "Takes effect on the next Argus process."
}
