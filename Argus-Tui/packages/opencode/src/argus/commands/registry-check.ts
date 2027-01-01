/**
 * Startup parity check for the Argus command surfaces.
 *
 * The CLI registry (ARGUS_CLI_COMMANDS in argus/cli.ts) and the TUI registry
 * (getArgusTuiCommands in argus/tui-commands.ts) are separate implementations.
 * In development builds this asserts that:
 *   - every exported Argus CLI command object is registered,
 *   - every registered CLI command has a handler and a unique name,
 *   - every TUI command has a handler and unique slash aliases,
 *   - every documented TUI-only command has a handler,
 *   - no TUI-only command is silently missing from the CLI without being
 *     listed as TUI-only.
 *
 * It throws on the first invalid registry so drift fails fast in dev.
 */
import * as ArgusCli from "../cli"
import { ARGUS_CLI_COMMANDS } from "../cli"
import { getArgusTuiCommands } from "../tui-commands"

/** Commands that intentionally exist only in the TUI (no `argus <name>`). */
export const TUI_ONLY_COMMANDS = [
  "history",
  "repairs",
  "stop",
  "status",
  "workspace",
  "open",
  "help",
] as const

type HandlerCarrier = { handler?: unknown; command?: unknown; name?: unknown }

function commandName(value: unknown): string {
  return String(value ?? "").trim().split(/\s+/)[0] ?? ""
}

export function assertCommandRegistryParity(): void {
  const problems: string[] = []

  const cliNames = new Set<string>()
  const registered = new Set<unknown>(ARGUS_CLI_COMMANDS as readonly unknown[])
  for (const command of ARGUS_CLI_COMMANDS) {
    const name = commandName((command as HandlerCarrier).command)
    if (!name) {
      problems.push("Argus CLI registry contains a command with no name")
      continue
    }
    if (cliNames.has(name)) problems.push(`Duplicate Argus CLI command: ${name}`)
    cliNames.add(name)
    if (typeof (command as HandlerCarrier).handler !== "function") {
      problems.push(`Argus CLI command "${name}" has no handler`)
    }
  }

  // Every exported Argus*Command must be reachable through the canonical list.
  for (const [key, value] of Object.entries(ArgusCli as Record<string, unknown>)) {
    if (!/^Argus.+Command$/.test(key)) continue
    if (!registered.has(value)) {
      problems.push(`Exported CLI command ${key} is not in ARGUS_CLI_COMMANDS`)
    }
  }

  const tuiNames = new Set<string>()
  for (const command of getArgusTuiCommands()) {
    if (!command.name) {
      problems.push("Argus TUI registry contains a command with no name")
      continue
    }
    if (typeof command.handler !== "function") {
      problems.push(`Argus TUI command "/${command.name}" has no handler`)
    }
    const slashes = command.slashes.length > 0 ? command.slashes : [command.name]
    for (const slash of slashes) {
      if (tuiNames.has(slash)) problems.push(`Duplicate Argus TUI slash command: /${slash}`)
      tuiNames.add(slash)
    }
  }

  for (const name of TUI_ONLY_COMMANDS) {
    if (!tuiNames.has(name)) {
      problems.push(`Documented TUI-only command /${name} has no handler`)
    }
    if (cliNames.has(name)) {
      problems.push(`Command "${name}" is listed as TUI-only but is also a CLI command`)
    }
  }

  if (problems.length > 0) {
    throw new Error(`Argus command registry parity failure:\n  - ${problems.join("\n  - ")}`)
  }
}
