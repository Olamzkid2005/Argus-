import { ConfigLoader } from "./loader"

export interface ToolSettings {
  enabled?: string[]
  disabled?: string[]
  paths?: Record<string, string>
  timeouts?: Record<string, number>
  circuit_breaker?: {
    max_failures?: number
    cooldown_ms?: number
  }
}

export interface ResolvedToolConfig {
  isEnabled(toolName: string): boolean
  getPath(toolName: string): string | undefined
  getTimeout(toolName: string): number | undefined
  getCircuitBreakerConfig(): { maxFailures: number; cooldownMs: number }
}

// Blocker 22: Relaxed defaults — was 5 failures / 5 min cooldown.
// Increased maxFailures to 8 to avoid killing tools on transient errors
// (network jitter, MCP worker restarts). Reduced cooldown to 120s so
// tools recover faster. These can still be overridden via config YAML.
const DEFAULT_CIRCUIT_BREAKER = {
  maxFailures: 8,
  cooldownMs: 120_000,
}

export class ToolConfig implements ResolvedToolConfig {
  private settings: ToolSettings

  constructor(settings?: ToolSettings) {
    this.settings = settings ?? {}
  }

  static async load(): Promise<ToolConfig> {
    try {
      return new ToolConfig(ConfigLoader.loadToolsConfig())
    } catch (e) {
      console.warn(`[tool-config] Could not load tools config:`, (e as Error).message)
      return new ToolConfig({})
    }
  }

  isEnabled(toolName: string): boolean {
    if (this.settings.disabled?.includes(toolName)) return false
    if (this.settings.enabled && this.settings.enabled.length > 0 && !this.settings.enabled.includes(toolName)) return false
    return true
  }

  getPath(toolName: string): string | undefined {
    return this.settings.paths?.[toolName]
  }

  getTimeout(toolName: string): number | undefined {
    return this.settings.timeouts?.[toolName]
  }

  getCircuitBreakerConfig(): { maxFailures: number; cooldownMs: number } {
    return {
      maxFailures: this.settings.circuit_breaker?.max_failures ?? DEFAULT_CIRCUIT_BREAKER.maxFailures,
      cooldownMs: this.settings.circuit_breaker?.cooldown_ms ?? DEFAULT_CIRCUIT_BREAKER.cooldownMs,
    }
  }
}
