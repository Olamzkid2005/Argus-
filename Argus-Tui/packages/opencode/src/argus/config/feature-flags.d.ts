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
import type { IFeatureFlags } from "@opencode/runtime";
/**
 * Parse a boolean environment variable the same way the Python worker's
 * ``feature_flags.parse_env_boolean`` does: known true/false spellings, plus
 * finite decimal numbers where zero is false and non-zero is true. Blank,
 * whitespace-only and unrecognised values return undefined so the caller
 * keeps its built-in default.
 */
export declare function parseEnvBoolean(raw: string | undefined): boolean | undefined;
/** True when ARGUS_AUTONOMOUS enables autonomous mode (same spellings as parseEnvBoolean). */
export declare function isAutonomousMode(): boolean;
export declare enum Feature {
    WORKFLOW_REGISTRY = "workflow_registry",
    ENGAGEMENT_STORE = "engagement_store",
    DETERMINISTIC_FALLBACK = "deterministic_fallback",
    APPROVAL_GATES = "approval_gates",
    LLM_FINDING_ANALYSIS = "llm_finding_analysis",
    ENCRYPTION_AT_REST = "encryption_at_rest",
    SPEC_SELF_LEARNING = "spec_self_learning",
    INCREMENTAL_INTELLIGENCE = "incremental_intelligence"
}
export declare class FeatureFlags implements IFeatureFlags {
    private flags;
    private sources;
    constructor(overrides?: Partial<Record<Feature, boolean>>);
    /** Apply overrides from any source with proper precedence tracking */
    applyOverrides(overrides: Partial<Record<Feature, boolean>>, source: string): void;
    /**
     * Load from environment variables (ARGUS_FEATURE_*).
     *
     * Also checks ARGUS_AUTONOMOUS=1 — when set, autonomy-related features
     * are enabled by default as an autonomous profile. Individual
     * ARGUS_FEATURE_* env vars take precedence over the profile, allowing
     * explicit overrides to disable specific features.
     */
    loadFromEnv(): void;
    /** Returns true when running in autonomous mode (ARGUS_AUTONOMOUS=1) */
    isAutonomousMode(): boolean;
    /**
     * In autonomous mode, fail hard if required features are disabled.
     * Throws an error listing which features must be enabled.
     */
    failIfAutonomousFeaturesDisabled(): void;
    /** Load from a config object (from argus.config.yaml) */
    loadFromConfig(configObj: Record<string, boolean>): void;
    /**
     * Validate that no unknown feature keys exist in the config.
     * In autonomous mode, this fails hard with an error listing unknown keys.
     */
    validateKeys(configObj: Record<string, unknown>): void;
    /** Load from ~/.argus/config.yaml (user config) */
    loadFromUserConfig(configPath?: string): void;
    /** Returns true when ALL feature flags are disabled (degraded mode) */
    isDegradedMode(): boolean;
    /** Check if a feature is enabled */
    isEnabled(feature: Feature): boolean;
    /** Check if ALL listed features are enabled */
    allEnabled(...features: Feature[]): boolean;
    /** Check if ANY of the listed features is enabled */
    anyEnabled(...features: Feature[]): boolean;
    /** Get all features with their current state and source */
    dump(): Record<string, {
        enabled: boolean;
        source: string;
    }>;
}
export interface FeatureFlagPaths {
    project?: string;
    user?: string;
}
export interface FeatureFlagResolveOptions {
    /** File locations; defaults to the shared runtime paths. */
    paths?: FeatureFlagPaths;
    /** Per-run CLI overrides: the highest-precedence source. */
    cli?: Partial<Record<Feature, boolean>>;
}
/**
 * The one authoritative feature-flag resolution.
 *
 * Sources are applied lowest precedence first so each later source wins:
 *   1. built-in defaults (the constructor)
 *   2. user config      (~/.argus/config.yaml)
 *   3. project config   (<project root>/argus.config.yaml)
 *   4. environment      (ARGUS_FEATURE_*, ARGUS_AUTONOMOUS profile)
 *   5. CLI overrides    (--enable-* flags, passed by the caller)
 */
export declare function resolveFeatureFlags(options?: FeatureFlagResolveOptions): FeatureFlags;
export declare function getFeatureFlags(paths?: FeatureFlagPaths): FeatureFlags;
export declare function resetFeatureFlags(): void;
