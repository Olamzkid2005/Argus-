/**
 * Feature settings the Python worker reads from its own environment.
 *
 * The Python worker's feature_flags module resolves `ARGUS_FF_<NAME>` (and the
 * autonomous profile), while the operator edits `features.*` in argus.config.yaml
 * through the /config overlay. Without a bridge the two never meet: toggling a
 * setting in /config would write the file and leave the worker unchanged.
 *
 * Only settings whose Python consumer exists are mapped here. The spawned
 * worker receives the resolved value explicitly so a config-file choice also
 * overrides any value inherited from the parent shell/.env.
 */
import { SETTINGS, resolveSetting } from "./settings"

/** argus.config.yaml `features.<key>` → Python worker environment variable. */
export const WORKER_FEATURE_ENV: Readonly<Record<string, string>> = {
  spec_self_learning: "ARGUS_FF_SPEC_SELF_LEARNING",
  incremental_intelligence: "ARGUS_FF_INCREMENTAL_INTELLIGENCE",
}

/**
 * Resolve the worker feature-flag environment from the same user/project
 * config (and ARGUS_FEATURE_* overrides) the /config overlay shows.
 *
 * A malformed config file must not block spawning the worker: that case is
 * left to the worker's own default instead of crashing the assessment.
 */
export function workerFeatureEnvironment(): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [feature, envName] of Object.entries(WORKER_FEATURE_ENV)) {
    const setting = SETTINGS.find((entry) => entry.id === `features.${feature}`)
    if (!setting) continue
    try {
      const resolved = resolveSetting(setting)
      env[envName] = resolved.value === "true" ? "1" : "0"
    } catch {
      // Leave this flag unset so the worker keeps its built-in default.
    }
  }
  return env
}
