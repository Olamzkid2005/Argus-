/**
 * /flows — TUI surface for business-flow operations.
 *
 * Delegates to the Python CLI (`argus business-flows ...`) so flows, provisioning,
 * rate-limit approvals and the promotion gate use the same persisted state as
 * the CLI and worker rather than a second TypeScript implementation.
 */

import { spawn } from "child_process"
import { join } from "path"

import { resolveDefaultPython } from "../bridge/mcp-client"
import { PROJECT_ROOT } from "../shared/path"
import * as Log from "@opencode-ai/core/util/log"

const WORKERS_DIR = join(PROJECT_ROOT, "argus-workers")

const USAGE = [
  "Usage: /flows <action> [args]",
  "  flows",
  "  flow-approve <engagement-id> <flow-id> --target <url> --approved-by <who>",
  "  flow-run <engagement-id> <flow-id> --target <url> [--identities <json>] [--dry-run]",
  "  lab-approve <engagement-id> --target <url> --approved-by <who>",
  "  provision-enable <engagement-id> [--disable]",
  "  provision-approve <engagement-id> --approved-by <who>",
  "  rate-limit-approve <engagement-id> <endpoint-class> --approved-by <who> [--target <url>]",
  "  promotion-gate",
  "  health [--json] [--results <file>]",
  "  regression --target <url> [--dry-run] [--json]",
].join("\n")

type Exec = (python: string, args: string[]) => Promise<string>

const runPython: Exec = (python, args) =>
  new Promise((resolve, reject) => {
    const child = spawn(python, args, {
      cwd: WORKERS_DIR,
      stdio: ["ignore", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString()
    })
    child.stderr.on("data", (d: Buffer) => {
      const text = d.toString()
      stderr += text
      for (const line of text.split(/\r?\n/)) {
        if (line.trim()) Log.Default.info("flows", { stream: "stderr", line })
      }
    })
    child.on("error", reject)
    child.on("close", (code) => {
      if (code === 0) resolve(stdout)
      else reject(new Error(stderr.trim() || stdout.trim() || `exit code ${code}`))
    })
  })

/** Test seam: never spawn a real Python process in a unit test. */
let execPython: Exec = runPython

export function setFlowsExecutor(executor: Exec | undefined): void {
  execPython = executor ?? runPython
}

function tokenizeCommand(args: string): string[] {
  const tokens: string[] = []
  let current = ""
  let quote: '"' | "'" | null = null
  let started = false
  const input = args.trim()
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (quote) {
      if (ch === quote) {
        quote = null
      } else if (ch === "\\" && quote === '"' && i + 1 < input.length) {
        current += input[++i]
      } else {
        current += ch
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      started = true
      continue
    }
    if (ch === "\\" && i + 1 < input.length) {
      current += input[++i]
      started = true
      continue
    }
    if (/\s/.test(ch)) {
      if (started) {
        tokens.push(current)
        current = ""
        started = false
      }
      continue
    }
    current += ch
    started = true
  }
  if (started) tokens.push(current)
  return tokens
}

export async function flowsCommand(
  args: string,
  python: string = resolveDefaultPython()
): Promise<string> {
  const tokens = tokenizeCommand(args)
  if (tokens.length === 0) return USAGE
  try {
    const output = await execPython(python, [
      "-m",
      "cli.main",
      "business-flows",
      ...tokens,
    ])
    return output.trim() || "OK"
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return `flows failed: ${message}`
  }
}
