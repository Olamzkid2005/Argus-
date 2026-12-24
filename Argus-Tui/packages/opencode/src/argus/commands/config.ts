import { existsSync, readFileSync, statSync } from "fs"
import { join } from "path"
import { StoragePaths } from "../storage/paths"
import { Feature, resolveFeatureFlags } from "../config/feature-flags"
import { SETTINGS, resolveSetting } from "../config/settings"

interface ConfigEntry {
  key: string
  value: string
  source: "default" | "env" | "user_config" | "project_config" | "cli"
}

export async function configCommand(filter?: string): Promise<string> {
  const entries: ConfigEntry[] = []

  // Built-in defaults (feature flags are resolved below, not hardcoded)
  const defaults: Record<string, string> = {
    "evidence.retention_days": "30",
    "evidence.max_engagement_size_mb": "500",
    "evidence.capture_har": "false",
    "evidence.capture_video": "false",
    "evidence.capture_threshold": "HIGH",
    "browser.headless": "true",
    "browser.verification_enabled": "true",
    "workflows.autoload": "true",
    "replan.max_cycles": "10",
    "delegation.max_depth": "3",
    "delegation.max_direct_children": "5",
    "credentials.default_path": StoragePaths.credentials,
    "db.path": StoragePaths.db,
    "db.wal_mode": "true",
  }

  for (const [key, value] of Object.entries(defaults)) {
    entries.push({ key, value, source: "default" })
  }

  // Effective feature flag values: reflect YAML files, ARGUS_FEATURE_* and
  // ARGUS_AUTONOMOUS, plus the worker ARGUS_FF_* fallback where one exists.
  const flagDump = resolveFeatureFlags().dump()
  const sourceMap: Record<string, ConfigEntry["source"]> = {
    default: "default",
    env: "env",
    environment: "env",
    autonomous_profile: "env",
    user_config: "user_config",
    user: "user_config",
    project_config: "project_config",
    project: "project_config",
    cli: "cli",
  }
  for (const feature of Object.values(Feature)) {
    const key = `features.${feature}`
    const setting = SETTINGS.find((entry) => entry.id === key)
    let resolved: ReturnType<typeof resolveSetting> | undefined
    if (setting) {
      // Malformed YAML must not crash `/config`; resolveFeatureFlags already
      // tolerates it, so fall back to the flag dump on the same error.
      try {
        resolved = resolveSetting(setting)
      } catch {
        resolved = undefined
      }
    }
    if (resolved) {
      const rawSource = resolved.source === "environment" ? "env" : resolved.source
      entries.push({ key, value: resolved.value, source: sourceMap[rawSource] ?? "default" })
    } else {
      const dump = flagDump[feature]
      entries.push({
        key,
        value: String(dump?.enabled ?? false),
        source: sourceMap[dump?.source ?? "default"] ?? "default",
      })
    }
  }

  // Environment variable overrides
  const envVars: Record<string, string> = {
    ARGUS_WORKERS_PATH: "workers.path",
    ARGUS_PYTHON: "python.path",
    ARGUS_ALLOWED_GIT_HOSTS: "security.allowed_git_hosts",
    ARGUS_CREDS_PATH: "credentials.path",
    ARGUS_DB_PATH: "db.path",
  }

  for (const [envVar, configKey] of Object.entries(envVars)) {
    const val = process.env[envVar]
    if (val) {
      entries.push({ key: configKey, value: val, source: "env" })
    }
  }

  // User config file (~/.argus/config.yaml or credentials.json)
  const userConfigPath = StoragePaths.credentials
  if (existsSync(userConfigPath)) {
    const size = statSync(userConfigPath).size
    entries.push({ key: "credentials.file_exists", value: "true", source: "user_config" })
    entries.push({ key: "credentials.file_size_bytes", value: String(size), source: "user_config" })
  }

  // Project config (./argus.config.yaml)
  const projectConfigPath = join(process.cwd(), "argus.config.yaml")
  if (existsSync(projectConfigPath)) {
    entries.push({ key: "project_config.exists", value: "true", source: "project_config" })
  }

  const lines: string[] = []
  lines.push("Argus Configuration")
  lines.push("═".repeat(60))
  lines.push("")

  // Apply filter if provided
  const filtered = filter
    ? entries.filter((e) => e.key.includes(filter) || e.value.includes(filter))
    : entries

  // Group by source
  const sources = ["default", "env", "user_config", "project_config", "cli"] as const
  for (const source of sources) {
    const group = filtered.filter((e) => e.source === source)
    if (group.length === 0) continue

    const sourceLabel = source === "default" ? "Built-in defaults"
      : source === "env" ? "Environment variables"
      : source === "user_config" ? "User config (~/.argus/)"
      : source === "project_config" ? "Project config (./argus.config.yaml)"
      : "CLI flags"

    lines.push(`[${sourceLabel}]`)
    for (const entry of group) {
      // Mask sensitive values
      const displayValue = entry.key.includes("password") || entry.key.includes("secret") || entry.key.includes("key")
        ? "****"
        : entry.value
      lines.push(`  ${entry.key} = ${displayValue}`)
    }
    lines.push("")
  }

  if (filtered.length !== entries.length) {
    lines.push(`(${filtered.length}/${entries.length} entries match filter "${filter}")`)
  }

  return lines.join("\n")
}
