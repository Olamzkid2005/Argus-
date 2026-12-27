/**
 * Resolve a Python interpreter for tests that drive the real argus-workers
 * Python authority. A worktree may have no `.venv` of its own, so after the
 * configured/worktree lookup falls through to bare `python3`, try the main
 * checkout's argus-workers venv. This keeps tests self-contained instead of
 * requiring `ARGUS_PYTHON` to be exported by whoever runs them.
 */
import { existsSync } from "node:fs"
import { join } from "node:path"
import { PROJECT_ROOT } from "../../../../src/argus/shared/path"
import { resolveIntelligencePython } from "../../../../src/tool/argus-intelligence"

export function resolveTestPython(env: Record<string, string>, workers: string): string {
  const resolved = resolveIntelligencePython(env, workers)
  if (resolved !== "python3") return resolved
  const fallback = [
    join(PROJECT_ROOT, "..", "..", "argus-workers", ".venv", "bin", "python3.13"),
    join(PROJECT_ROOT, "..", "..", "argus-workers", ".venv", "bin", "python3"),
  ].find((candidate) => existsSync(candidate))
  return fallback ?? resolved
}
