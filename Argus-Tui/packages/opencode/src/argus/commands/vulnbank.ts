/**
 * /vulnbank — TUI surface for VulnBank gap-closure operations.
 *
 * Delegates to the Python CLI (`argus vulnbank ...`) so flows, provisioning,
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
  "Usage: /vulnbank <action> [args]",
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
        if (line.trim()) Log.Default.info("vulnbank", { stream: "stderr", line })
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

export function setVulnbankExecutor(executor: Exec | undefined): void {
  execPython = executor ?? runPython
}

export async function vulnbankCommand(
  args: string,
  python: string = resolveDefaultPython()
): Promise<string> {
  const tokens = args.trim().split(/\s+/).filter(Boolean)
  if (tokens.length === 0) return USAGE
  try {
    const output = await execPython(python, [
      "-m",
      "cli.main",
      "vulnbank",
      ...tokens,
    ])
    return output.trim() || "OK"
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return `vulnbank failed: ${message}`
  }
}
