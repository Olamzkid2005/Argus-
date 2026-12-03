/**
 * Child-process fixture for the native tool environment tests.
 *
 * Prints the environment the child actually received (as JSON) so a test can
 * assert exactly what the runner let across the process boundary. It can also
 * append to a marker file, which lets a refusal test prove that no child was
 * spawned at all.
 *
 * No network access, no real credentials: the tests supply throwaway values.
 */
import { appendFileSync } from "node:fs"

const marker = process.env["ARGUS_ENV_FIXTURE_MARKER"]
if (marker) appendFileSync(marker, "spawned\n")

console.log(
  JSON.stringify({
    env: { ...process.env },
    argv: process.argv.slice(2),
    cwd: process.cwd(),
  }),
)
