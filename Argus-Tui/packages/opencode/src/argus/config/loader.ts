/**
 * Config Loader (Task 0.0.x / Option B)
 *
 * Reads ./argus.config.yaml and ~/.argus/config.yaml, validates
 * with Zod, and produces a typed config object. Single-source loading
 * for now (no deep-merge) — merge logic will be added when user config
 * is exercised.
 *
 * Precedence (future):  CLI flags > Env vars > Project config > User config > Defaults
 * Current: Project config only (feature flags + evidence settings).
 */
import { existsSync, readFileSync } from "fs"
import { projectConfigPath, userConfigPath } from "./paths"
import { z } from "zod"
import { parse as YAML } from "yaml"
import { Confidence } from "../shared/types"
import { isAutonomousMode } from "./feature-flags"

// ── Schema ──
// Single source of truth: export the inferred type, never maintain a parallel interface.

// `capture_threshold` is written by hand in argus.config.yaml, where the
// readable name ("HIGH") is what operators reach for — `argus config` prints
// exactly that spelling as the default. Every consumer wants the numeric
// Confidence, so both shapes are accepted and normalised here (same
// "both shapes accepted" convention as the worker's report ingestion).
const CAPTURE_THRESHOLD_NAMES: Record<string, Confidence> = {
  INFORMATIONAL: Confidence.INFORMATIONAL,
  INFO: Confidence.INFORMATIONAL,
  LOW: Confidence.LOW,
  MEDIUM: Confidence.MEDIUM,
  HIGH: Confidence.HIGH,
  VERIFIED: Confidence.VERIFIED,
  CONFIRMED: Confidence.CONFIRMED,
}

const CaptureThresholdSchema = z
  .union([z.number().int().min(0).max(5), z.string()])
  .transform((value, ctx): Confidence => {
    if (typeof value === "number") return value as Confidence
    const resolved = CAPTURE_THRESHOLD_NAMES[value.trim().toUpperCase()]
    if (resolved === undefined) {
      ctx.addIssue({
        code: "custom",
        message:
          `Unknown evidence.capture_threshold "${value}" — use a level 0-5 or one of ` +
          Object.keys(CAPTURE_THRESHOLD_NAMES).join(", "),
      })
      return z.NEVER
    }
    return resolved
  })

const EvidenceConfigSchema = z.object({
  retention_days: z.number().int().positive().default(30),
  max_engagement_size_mb: z.number().positive().default(500),
  capture_har: z.boolean().default(false),
  capture_video: z.boolean().default(false),
  capture_threshold: CaptureThresholdSchema.default(Confidence.HIGH),
})

// M2: only feature flags with a real runtime consumer are accepted. Retired
// keys (workflow_registry, engagement_store, encryption_at_rest) are rejected
// loudly instead of silently promising behaviour that never happens.
const FeaturesConfigSchema = z
  .object({
    deterministic_fallback: z.boolean().optional(),
    approval_gates: z.boolean().optional(),
    llm_finding_analysis: z.boolean().optional(),
    spec_self_learning: z.boolean().optional(),
    incremental_intelligence: z.boolean().optional(),
  })
  .strict()

const EncryptionConfigSchema = z.object({
  enabled: z.boolean().default(true),
})

const StorageConfigSchema = z.object({
  encryption: EncryptionConfigSchema.default({ enabled: true }),
})

const DelegationConfigSchema = z.object({
  max_depth: z.number().int().min(0).max(10).default(3),
  max_direct_children: z.number().int().min(1).max(50).default(5),
})

const ScopeConfigSchema = z.object({
  mode: z.enum(["warn", "allowlist", "open"]).default("allowlist"),
  allowed_targets: z.array(z.string()).default([]),
  blocked_targets: z.array(z.string()).default([]),
  git_host_policy: z.enum(["allowlist", "allow_all"]).default("allowlist"),
  allowed_git_hosts: z.array(z.string()).default([]),
})

// F-17: settings that argus.config.yaml accepts must survive validation.
const RateLimitingConfigSchema = z.object({
  // 0 disables cross-tool rate limiting.
  per_host_requests_per_second: z.number().int().min(0).default(50),
})

const ToolsConfigSchema = z.object({
  enabled: z.array(z.string()).default([]),
  disabled: z.array(z.string()).default([]),
  paths: z.record(z.string(), z.string()).default({}),
  timeouts: z.record(z.string(), z.number().positive()).default({}),
  circuit_breaker: z
    .object({
      max_failures: z.number().int().min(1).default(8),
      cooldown_ms: z.number().int().min(0).default(120_000),
    })
    .default({ max_failures: 8, cooldown_ms: 120_000 }),
})

// Kept optional without defaults so environment/CLI limits can still apply
// when a field is absent from both config files.
const ReplanConfigSchema = z.object({
  max_cycles: z.number().int().min(0).optional(),
  llm_max_cycles: z.number().int().min(0).optional(),
})

const ArgusConfigSchema = z.object({
  features: FeaturesConfigSchema.optional(),
  evidence: EvidenceConfigSchema.optional(),
  storage: StorageConfigSchema.optional(),
  delegation: DelegationConfigSchema.optional(),
  rate_limiting: RateLimitingConfigSchema.optional(),
  tools: ToolsConfigSchema.optional(),
  replan: ReplanConfigSchema.optional(),
  security: z.object({
    scope: ScopeConfigSchema.optional(),
    allowed_git_hosts: z.array(z.string()).default([]),
  }).optional(),
})

export type ArgusConfig = z.infer<typeof ArgusConfigSchema>
/** The parsed YAML shape, before defaults are applied. */
export type Parsed = z.input<typeof ArgusConfigSchema>

export class ConfigLoader {
  /** <project root>/argus.config.yaml, resolved by config/paths. */
  static get PROJECT_CONFIG_PATH(): string {
    return projectConfigPath()
  }
  /** ~/.argus/config.yaml (honours ARGUS_DATA_DIR), resolved by config/paths. */
  static get USER_CONFIG_PATH(): string {
    return userConfigPath()
  }

  /**
   * Load and validate config from project config file.
   * Returns defaults if file is missing or unparseable.
   * Throws ZodError if the file exists but has structurally invalid fields.
   */
  static loadProjectConfig(): ArgusConfig {
    return ConfigLoader.loadFrom(ConfigLoader.PROJECT_CONFIG_PATH)
  }

  /**
   * The effective evidence settings: user config under project config, each
   * validated by EvidenceConfigSchema. Project wins entry by entry, matching
   * the documented precedence (evidence has no env/CLI override).
   *
   * The files are read raw and merged before the schema is applied: parsing
   * each file first fills every missing field with a default, and those
   * defaults would then overwrite values the user file explicitly set.
   * A malformed file throws rather than silently falling back.
   */
  static loadDelegationConfig(): NonNullable<ArgusConfig["delegation"]> {
    const merged = {
      ...ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH).delegation,
      ...ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH).delegation,
    }
    return DelegationConfigSchema.parse(merged)
  }

  static loadEvidenceConfig(): NonNullable<ArgusConfig["evidence"]> {
    const merged = {
      ...ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH).evidence,
      ...ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH).evidence,
    }
    return EvidenceConfigSchema.parse(merged)
  }

  /** Effective rate limiting settings (user config under project config). */
  static loadRateLimitingConfig(): NonNullable<ArgusConfig["rate_limiting"]> {
    const merged = {
      ...ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH).rate_limiting,
      ...ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH).rate_limiting,
    }
    return RateLimitingConfigSchema.parse(merged)
  }

  /** Effective tool settings (user config under project config). */
  static loadToolsConfig(): NonNullable<ArgusConfig["tools"]> {
    const merged = {
      ...ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH).tools,
      ...ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH).tools,
    }
    return ToolsConfigSchema.parse(merged)
  }

  /** Effective replan settings; absent fields stay undefined for env fallback. */
  static loadReplanConfig(): NonNullable<ArgusConfig["replan"]> {
    const merged = {
      ...ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH).replan,
      ...ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH).replan,
    }
    return ReplanConfigSchema.parse(merged)
  }

  /**
   * Load and validate config from user config file.
   * Returns defaults if file is missing or unparseable.
   * Throws ZodError if the file exists but has structurally invalid fields.
   */
  static loadUserConfig(): ArgusConfig {
    return ConfigLoader.loadFrom(ConfigLoader.USER_CONFIG_PATH)
  }

  /**
   * Validate an already-parsed config object with the same schema loadFrom
   * uses. The /config overlay checks an edited YAML tree with this before it
   * writes it, so an invalid value can never reach disk.
   */
  static parse(value: unknown): ArgusConfig {
    return ArgusConfigSchema.parse(value ?? {})
  }

  /**
   * Read and parse a config file without applying schema defaults.
   *
   * The /config overlay resolves precedence per key, so it must see only the
   * entries a file actually sets: a defaulted value from the project file
   * would otherwise mask a real user value below it.
   *
   * Missing files return {}. Existing files with YAML syntax errors throw:
   * silently treating a broken security/evidence file as empty would mask
   * the same failure loadEvidenceConfig documents as an error and could let
   * defaults replace an operator's intended stricter values.
   */
  static readRaw(path: string): Parsed {
    if (!existsSync(path)) return {}
    let parsed: unknown
    try {
      parsed = YAML(readFileSync(path, "utf-8"))
    } catch (err) {
      throw new Error(`Could not parse ${path}: ${(err as Error).message}`)
    }
    if (typeof parsed !== "object" || parsed === null) return {}
    return parsed as Parsed
  }

  /**
   * Load and validate config from an arbitrary path.
   * Returns defaults (empty config) if the file is missing or unparseable.
   * Throws ZodError if the file exists but has structurally invalid fields
   * (wrong types, out-of-range values).
   */
  static loadFrom(path: string): ArgusConfig {
    if (!existsSync(path)) return {}

    let raw: string
    try {
      raw = readFileSync(path, "utf-8")
    } catch {
      return {}
    }

    let parsed: unknown
    try {
      parsed = YAML(raw)
    } catch {
      return {}
    }

    if (typeof parsed !== "object" || parsed === null) return {}

    // Warn about unknown keys in the config to catch typos (blocker 59)
    if (parsed && typeof parsed === "object") {
      const knownKeys = new Set([
        "features", "evidence", "storage", "security",
        "delegation", "rate_limiting", "tools", "replan",
      ])
      for (const key of Object.keys(parsed as Record<string, unknown>)) {
        if (!knownKeys.has(key)) {
          const msg = `[config] Unknown config key "${key}" in ${path} — this key has no effect. Possible typo?`
          if (isAutonomousMode()) {
            throw new Error(msg)
          }
          console.warn(msg)
        }
      }
    }

    return ArgusConfigSchema.parse(parsed)
  }
}
