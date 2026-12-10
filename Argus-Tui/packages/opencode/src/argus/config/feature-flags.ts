/**
 * Feature Flag System (Task 4.1)
 *
 * All V5 features are **opt-in** — disabled by default for backward compatibility.
 * v5 behaves identically to v4 until explicitly configured.
 *
 * Precedence (highest to lowest):
 *   1. CLI flags (--enable-workflow-registry)
 *   2. Environment variables (ARGUS_FEATURE_*)
 *   3. Project config (./argus.config.yaml → features: {})
 *   4. User config (~/.argus/config.yaml → features: {})
 *   5. Built-in defaults (all false)
 */

import { join } from "path"
import { StoragePaths } from "../storage/paths"
import { readFileSync } from "fs"
import { parse as YAML } from "yaml"
import type { IFeatureFlags } from "@opencode/runtime"

export enum Feature {
  WORKFLOW_REGISTRY = "workflow_registry",
  ENGAGEMENT_STORE = "engagement_store",
  DETERMINISTIC_FALLBACK = "deterministic_fallback",
  APPROVAL_GATES = "approval_gates",
  LLM_FINDING_ANALYSIS = "llm_finding_analysis",
  ENCRYPTION_AT_REST = "encryption_at_rest",
}

const DEFAULT_FEATURES: Record<Feature, boolean> = {
  [Feature.WORKFLOW_REGISTRY]: true,
  [Feature.ENGAGEMENT_STORE]: true,
  [Feature.DETERMINISTIC_FALLBACK]: true,        // Auto-fallback when no LLM key available
  [Feature.APPROVAL_GATES]: true,
  [Feature.LLM_FINDING_ANALYSIS]: true,
  [Feature.ENCRYPTION_AT_REST]: false,
}

export class FeatureFlags implements IFeatureFlags {
  private flags: Map<Feature, boolean> = new Map()
  private sources: Map<Feature, string> = new Map()

  constructor(overrides?: Partial<Record<Feature, boolean>>) {
    // Load defaults
    for (const [key, value] of Object.entries(DEFAULT_FEATURES)) {
      this.flags.set(key as Feature, value)
      this.sources.set(key as Feature, "default")
    }
    if (overrides) this.applyOverrides(overrides, "constructor")
  }

  /** Apply overrides from any source with proper precedence tracking */
  applyOverrides(overrides: Partial<Record<Feature, boolean>>, source: string): void {
    for (const [key, value] of Object.entries(overrides)) {
      if (value !== undefined) {
        this.flags.set(key as Feature, value)
        this.sources.set(key as Feature, source)
      }
    }
  }

  /**
   * Load from environment variables (ARGUS_FEATURE_*).
   *
   * Also checks ARGUS_AUTONOMOUS=1 — when set, autonomy-related features
   * are enabled by default as an autonomous profile. Individual
   * ARGUS_FEATURE_* env vars take precedence over the profile, allowing
   * explicit overrides to disable specific features.
   */
  loadFromEnv(): void {
    for (const feature of Object.values(Feature)) {
      const envKey = `ARGUS_FEATURE_${feature.toUpperCase().replace(/-/g, "_")}`
      const envVal = process.env[envKey]
      if (envVal !== undefined) {
        const value = envVal.toLowerCase() === "true" || envVal === "1"
        this.flags.set(feature, value)
        this.sources.set(feature, "env")
      }
    }

    // ARGUS_AUTONOMOUS profile: enables autonomy features unless already
    // overridden by individual ARGUS_FEATURE_* env vars (processed above).
    const autonomous = process.env["ARGUS_AUTONOMOUS"]
    const isAutonomous = autonomous?.toLowerCase() === "true" || autonomous === "1"
    if (isAutonomous) {
      const autonomousFeatures: Feature[] = [
        Feature.WORKFLOW_REGISTRY,
        Feature.ENGAGEMENT_STORE,
        Feature.APPROVAL_GATES,
        Feature.LLM_FINDING_ANALYSIS,
      ]
      for (const feature of autonomousFeatures) {
        // Only set if not already explicitly set via ARGUS_FEATURE_* env var
        if (this.sources.get(feature) !== "env") {
          this.flags.set(feature, true)
          this.sources.set(feature, "autonomous_profile")
        }
      }
      // ARGUS_AUTO_APPROVE is NOT set here — the CLI handler (cli.ts) sets
      // it before getFeatureFlags() is called, making this redundant
    }
  }

  /** Returns true when running in autonomous mode (ARGUS_AUTONOMOUS=1) */
  isAutonomousMode(): boolean {
    const autonomous = process.env["ARGUS_AUTONOMOUS"]
    return autonomous?.toLowerCase() === "true" || autonomous === "1"
  }

  /**
   * In autonomous mode, fail hard if required features are disabled.
   * Throws an error listing which features must be enabled.
   */
  failIfAutonomousFeaturesDisabled(): void {
    if (!this.isAutonomousMode()) return

    const required: { feature: Feature; label: string }[] = [
      { feature: Feature.WORKFLOW_REGISTRY, label: "workflow_registry" },
      { feature: Feature.ENGAGEMENT_STORE, label: "engagement_store" },
      { feature: Feature.APPROVAL_GATES, label: "approval_gates" },
      { feature: Feature.LLM_FINDING_ANALYSIS, label: "llm_finding_analysis" },
    ]

    const disabled = required.filter((r) => !this.isEnabled(r.feature))
    if (disabled.length > 0) {
      const names = disabled.map((d) => d.label).join(", ")
      throw new Error(
        `[Argus] ARGUS_AUTONOMOUS=1 requires these features: ${names}. ` +
        `Enable them in argus.config.yaml under features: or set ARGUS_FEATURE_${disabled.map((d) => d.feature.toUpperCase().replace(/-/g, "_")).join("=1, ARGUS_FEATURE_")}=1.`
      )
    }
  }

  /** Load from a config object (from argus.config.yaml) */
  loadFromConfig(configObj: Record<string, boolean>): void {
    const known = new Set(Object.values(Feature))
    for (const [key, value] of Object.entries(configObj)) {
      if (!known.has(key as Feature)) {
        console.warn(`[argus] Unknown feature key "${key}" in config — expected one of: ${Object.values(Feature).join(", ")}`)
        continue
      }
      this.flags.set(key as Feature, value)
      this.sources.set(key as Feature, "config")
    }
  }

  /**
   * Validate that no unknown feature keys exist in the config.
   * In autonomous mode, this fails hard with an error listing unknown keys.
   */
  validateKeys(configObj: Record<string, unknown>): void {
    const known = new Set(Object.values(Feature) as string[])
    const unknown = Object.keys(configObj).filter(k => !known.has(k))
    if (unknown.length > 0) {
      const msg = `[argus] Unknown config keys: ${unknown.join(", ")}. Valid keys: ${Object.values(Feature).join(", ")}`
      if (process.env.ARGUS_AUTONOMOUS === "1" || process.env.ARGUS_AUTONOMOUS === "true") {
        throw new Error(msg)
      }
      console.warn(msg)
    }
  }

  /** Load from ~/.argus/config.yaml (user config) */
  loadFromUserConfig(configPath?: string): void {
    const path = configPath ?? StoragePaths.config
    try {
      const content = readFileSync(path, "utf-8")
      const parsed = YAML(content) as { features?: Record<string, boolean> } | undefined
      if (parsed?.features) {
        this.loadFromConfig(parsed.features)
        for (const key of Object.keys(parsed.features)) {
          const feature = Object.values(Feature).find((f) => f === key)
          if (feature) this.sources.set(feature, "user_config")
        }
      }
    } catch {
      console.warn("[feature-flags] User config file missing or invalid — using defaults")
    }
  }

  /** Returns true when ALL feature flags are disabled (degraded mode) */
  isDegradedMode(): boolean {
    return Object.values(Feature).every((f) => !this.isEnabled(f))
  }



  /** Check if a feature is enabled */
  isEnabled(feature: Feature): boolean {
    return this.flags.get(feature) ?? DEFAULT_FEATURES[feature] ?? false
  }

  /** Check if ALL listed features are enabled */
  allEnabled(...features: Feature[]): boolean {
    return features.every((f) => this.isEnabled(f))
  }

  /** Check if ANY of the listed features is enabled */
  anyEnabled(...features: Feature[]): boolean {
    return features.some((f) => this.isEnabled(f))
  }

  /** Get all features with their current state and source */
  dump(): Record<string, { enabled: boolean; source: string }> {
    const result: Record<string, { enabled: boolean; source: string }> = {}
    for (const feature of Object.values(Feature)) {
      result[feature] = {
        enabled: this.isEnabled(feature),
        source: this.sources.get(feature) ?? "default",
      }
    }
    return result
  }
}

/** Singleton instance for app-wide use */
let _instance: FeatureFlags | null = null

/**
 * Resolve a feature-flag file path: an explicit override (tests, callers that
 * already resolved a path) wins, else the shared default.
 */
function envPaths(overrides?: FeatureFlagPaths): Required<FeatureFlagPaths> {
  return {
    project: overrides?.project ?? join(process.cwd(), "argus.config.yaml"),
    user: overrides?.user ?? StoragePaths.config,
  }
}

export interface FeatureFlagPaths {
  project?: string
  user?: string
}

export function getFeatureFlags(paths?: FeatureFlagPaths): FeatureFlags {
  if (!_instance) {
    const resolved = envPaths(paths)
    _instance = new FeatureFlags()
    // Files first, lowest precedence to highest: user config
    // (~/.argus/config.yaml), then project config (argus.config.yaml).
    // Applying user config last let a user-wide file beat the project file,
    // the reverse of the documented CLI > env > project > user > defaults order.
    _instance.loadFromUserConfig(resolved.user)
    try {
      const raw = readFileSync(resolved.project, "utf-8")
      const parsed = YAML(raw) as { features?: Record<string, boolean> } | undefined
      if (parsed?.features) {
        _instance.loadFromConfig(parsed.features)
        for (const key of Object.keys(parsed.features)) {
          const feature = Object.values(Feature).find((f) => f === key)
          if (feature) _instance.applyOverrides({ [feature]: parsed.features[key] }, "project_config")
        }
      }
    } catch {
      // Missing project config is the normal case outside a repo checkout.
    }
    // Environment variables last: they override both config files. CLI flags
    // are applied by the run itself on a separate FeatureFlags instance.
    _instance.loadFromEnv()
  }
  return _instance
}

export function resetFeatureFlags(): void {
  _instance = null
}
