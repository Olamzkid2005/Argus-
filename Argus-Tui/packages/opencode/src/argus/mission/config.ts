/**
 * Mission resource and duration configuration.
 *
 * Defaults follow the project convention of one hour for an autonomous mission.
 * Values can be overridden from `argus.config.yaml` (`mission:` section),
 * project or user config, and by `ARGUS_MISSION_*` environment variables.
 * Environment variables win so a live test can configure a short mission
 * without editing a config file.
 */
import { ConfigLoader } from "../config/loader"
import type { MissionConfig } from "./types"

export const DEFAULT_MISSION_CONFIG: MissionConfig = {
  durationMs: 60 * 60 * 1000,
  maxCycles: 60,
  toolBudget: 120,
  tokenBudget: 2_000_000,
  maxConcurrentAssignments: 3,
  maxObjectives: 25,
  maxRetries: 2,
  stagnationThreshold: 3,
  cycleDelayMs: 250,
  heartbeatMs: 15_000,
  leaseTtlMs: 60_000,
}

type Env = Record<string, string | undefined>

function envNumber(env: Env, name: string): number | undefined {
  const raw = env[name]
  if (raw === undefined || raw.trim() === "") return undefined
  const value = Number(raw)
  return Number.isFinite(value) && value >= 0 ? Math.floor(value) : undefined
}

function pickNumber(input: Record<string, unknown> | undefined, key: string): number | undefined {
  if (!input) return undefined
  const value = input[key]
  const parsed = typeof value === "number" ? value : Number(value)
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : undefined
}

function readMissionSection(): Record<string, unknown> | undefined {
  try {
    const merged = {
      ...(ConfigLoader.readRaw(ConfigLoader.USER_CONFIG_PATH) as { mission?: Record<string, unknown> }).mission,
      ...(ConfigLoader.readRaw(ConfigLoader.PROJECT_CONFIG_PATH) as { mission?: Record<string, unknown> }).mission,
    }
    return Object.keys(merged).length ? merged : undefined
  } catch {
    return undefined
  }
}

export function resolveMissionConfig(
  overrides?: Partial<MissionConfig>,
  env: Env = process.env,
  section?: Record<string, unknown>,
): MissionConfig {
  const yaml = section ?? readMissionSection()
  const durationSeconds = envNumber(env, "ARGUS_MISSION_DURATION_SECONDS")
  const durationMs =
    overrides?.durationMs ??
    (durationSeconds !== undefined ? durationSeconds * 1000 : undefined) ??
    pickNumber(yaml, "duration_ms") ??
    (pickNumber(yaml, "duration_seconds") !== undefined ? pickNumber(yaml, "duration_seconds")! * 1000 : undefined) ??
    DEFAULT_MISSION_CONFIG.durationMs
  return {
    durationMs,
    maxCycles:
      overrides?.maxCycles ??
      envNumber(env, "ARGUS_MISSION_MAX_CYCLES") ??
      pickNumber(yaml, "max_cycles") ??
      DEFAULT_MISSION_CONFIG.maxCycles,
    toolBudget:
      overrides?.toolBudget ??
      envNumber(env, "ARGUS_MISSION_TOOL_BUDGET") ??
      pickNumber(yaml, "tool_budget") ??
      DEFAULT_MISSION_CONFIG.toolBudget,
    tokenBudget:
      overrides?.tokenBudget ??
      envNumber(env, "ARGUS_MISSION_TOKEN_BUDGET") ??
      pickNumber(yaml, "token_budget") ??
      DEFAULT_MISSION_CONFIG.tokenBudget,
    maxConcurrentAssignments:
      overrides?.maxConcurrentAssignments ??
      envNumber(env, "ARGUS_MISSION_MAX_ASSIGNMENTS") ??
      pickNumber(yaml, "max_concurrent_assignments") ??
      DEFAULT_MISSION_CONFIG.maxConcurrentAssignments,
    maxObjectives:
      overrides?.maxObjectives ??
      envNumber(env, "ARGUS_MISSION_MAX_OBJECTIVES") ??
      pickNumber(yaml, "max_objectives") ??
      DEFAULT_MISSION_CONFIG.maxObjectives,
    maxRetries:
      overrides?.maxRetries ??
      envNumber(env, "ARGUS_MISSION_MAX_RETRIES") ??
      pickNumber(yaml, "max_retries") ??
      DEFAULT_MISSION_CONFIG.maxRetries,
    stagnationThreshold:
      overrides?.stagnationThreshold ??
      envNumber(env, "ARGUS_MISSION_STAGNATION_THRESHOLD") ??
      pickNumber(yaml, "stagnation_threshold") ??
      DEFAULT_MISSION_CONFIG.stagnationThreshold,
    cycleDelayMs:
      overrides?.cycleDelayMs ??
      envNumber(env, "ARGUS_MISSION_CYCLE_DELAY_MS") ??
      pickNumber(yaml, "cycle_delay_ms") ??
      DEFAULT_MISSION_CONFIG.cycleDelayMs,
    heartbeatMs:
      overrides?.heartbeatMs ??
      envNumber(env, "ARGUS_MISSION_HEARTBEAT_MS") ??
      pickNumber(yaml, "heartbeat_ms") ??
      DEFAULT_MISSION_CONFIG.heartbeatMs,
    leaseTtlMs:
      overrides?.leaseTtlMs ??
      envNumber(env, "ARGUS_MISSION_LEASE_TTL_MS") ??
      pickNumber(yaml, "lease_ttl_ms") ??
      DEFAULT_MISSION_CONFIG.leaseTtlMs,
  }
}
