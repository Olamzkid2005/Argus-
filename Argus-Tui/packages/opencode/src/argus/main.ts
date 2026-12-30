/**
 * Argus CLI entry point.
 * Wires command definitions into yargs and parses process.argv.
 * Run: bun run src/argus/main.ts <command> [options]
 *
 * NOTE: .env files are auto-loaded by Bun; for Node.js runtimes,
 * add `import "dotenv/config"` here (requires dotenv dependency).
 */
import yargs from "yargs"
import { hideBin } from "yargs/helpers"
import {
  ArgusAssessCommand,
  ArgusBlitzCommand,
  ArgusDoctorCommand,
  ArgusReportCommand,
  ArgusResumeCommand,
  ArgusRecommendCommand,
  ArgusReconcileCommand,
  ArgusVerifyCommand,
  ArgusEvidenceCommand,
  ArgusConfigCommand,
  ArgusEncryptionCommand,
  ArgusSpecCommand,
  ArgusEngagementsCommand,
  ArgusFindingsCommand,
  ArgusWorkflowsCommand,
  ArgusToolsCommand,
  ArgusSkillCommand,
} from "./cli"

const cli = yargs(hideBin(process.argv))
  .scriptName("argus")
  // `--no-cache` is a real option name, not a negation of `cache`. With yargs'
  // default boolean-negation, `.strict()` rejected it as an unknown `cache`
  // argument, printed help, and exited 0 — so the documented flag silently did
  // nothing on this entry point (the TUI entry already disables negation).
  .parserConfiguration({ "boolean-negation": false })
  .command(ArgusAssessCommand)
  .command(ArgusBlitzCommand)
  .command(ArgusDoctorCommand)
  .command(ArgusReportCommand)
  .command(ArgusResumeCommand)
  .command(ArgusRecommendCommand)
  .command(ArgusReconcileCommand)
  .command(ArgusVerifyCommand)
  .command(ArgusEvidenceCommand)
  .command(ArgusConfigCommand)
  .command(ArgusEncryptionCommand)
  .command(ArgusSpecCommand)
  .command(ArgusEngagementsCommand)
  .command(ArgusFindingsCommand)
  .command(ArgusWorkflowsCommand)
  .command(ArgusToolsCommand)
  .command(ArgusSkillCommand)
  .usage("Usage: argus <command> [options]")
  // No custom message here: yargs already renders the full command list above,
  // so a message repeating it printed the Commands section twice.
  .demandCommand(1)
  .strict()
  .help()

// `parseAsync` so async handlers finish before cleanup.
await cli.parseAsync()

// Reading OpenCode's provider registry boots its managed Effect runtime.
// This CLI owns the process, so release it — otherwise the process will not
// terminate once anything has consulted the registry.
try {
  const { disposePlannerRuntime } = await import("./planner/model-registry")
  await disposePlannerRuntime()
} catch {
  // Cleanup is best-effort; a disposed/absent runtime must not mask the command result.
}
