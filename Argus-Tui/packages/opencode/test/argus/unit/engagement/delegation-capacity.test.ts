/**
 * Milestone 4 corrective — delegation capacity read from the authority.
 *
 * Exercises the REAL Python DelegationAuthority through the collaboration
 * capacity bridge: registration writes a persisted agent record whose `depth`
 * the authority adds 1 to at admission, and `capacity` must return that same
 * depth and the same child count the admission check reads.
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { callCollaborationLifecycle, readDelegationCapacity } from "../../../../src/argus/engagement/collaboration-lifecycle"
import { PROJECT_ROOT } from "../../../../src/argus/shared/path"
import { resolveIntelligencePython } from "../../../../src/tool/argus-intelligence"

function workersDir() {
  return join(PROJECT_ROOT, "argus-workers")
}

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "argus-m4-capacity-"))
  const saved = {
    ARGUS_COLLABORATION_DB: process.env.ARGUS_COLLABORATION_DB,
    ARGUS_CONTINUITY_DB: process.env.ARGUS_CONTINUITY_DB,
    ARGUS_RUN_DB: process.env.ARGUS_RUN_DB,
    ARGUS_DATA_DIR: process.env.ARGUS_DATA_DIR,
    ARGUS_LOCAL_MODE: process.env.ARGUS_LOCAL_MODE,
    ARGUS_DELEGATION_CONFIG: process.env.ARGUS_DELEGATION_CONFIG,
    ARGUS_DELEGATION_MAX_DEPTH: process.env.ARGUS_DELEGATION_MAX_DEPTH,
    ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: process.env.ARGUS_DELEGATION_MAX_DIRECT_CHILDREN,
    ARGUS_PYTHON: process.env.ARGUS_PYTHON,
  }
  const env: Record<string, string> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => v !== undefined) as [string, string][]),
    ARGUS_COLLABORATION_DB: join(dir, "collab.db"),
    ARGUS_CONTINUITY_DB: join(dir, "journal.db"),
    ARGUS_RUN_DB: join(dir, "engagement.db"),
    ARGUS_DATA_DIR: join(dir, "data"),
    ARGUS_LOCAL_MODE: "1",
    ARGUS_DELEGATION_CONFIG: join(dir, "none.yaml"),
    ARGUS_DELEGATION_MAX_DEPTH: "4",
    ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "2",
  }
  env.ARGUS_PYTHON = resolveIntelligencePython(env, workersDir())
  const python = env.ARGUS_PYTHON
  for (const key of Object.keys(env)) {
    if (key.startsWith("ARGUS_")) process.env[key] = env[key]
  }
  const stdout = execFileSync(
    python,
    [join(workersDir(), "tools", "run_engagement.py"), "--target", "https://app.example.test", "--json"],
    { cwd: workersDir(), env, encoding: "utf-8" },
  )
  const engagementId = String(JSON.parse(stdout).engagement_id)
  return {
    dir,
    env,
    engagementId,
    restore: () => {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

describe("milestone 4 — delegation capacity from the authority", () => {
  test("capacity returns the authority's limits, persisted depth and child count", async () => {
    const setupEnv = setup()
    try {
      const engagement = setupEnv.engagementId
      const parentSession = "capacity-parent"
      const common = {
        engagement_id: engagement,
        parent_session_id: "capacity-root",
        objective: "capacity probe",
        reason: "validation",
        execution_mode: "tui",
        agent: "general",
        task_type: "tui_task",
      }
      const registered = await callCollaborationLifecycle(
        "register",
        { ...common, session_id: parentSession },
        { env: setupEnv.env },
      )
      expect(registered.success).toBe(true)

      // Fresh parent: limits from the authority config, depth 1 (root+1), no children.
      const first = await readDelegationCapacity(engagement, parentSession, { env: setupEnv.env })
      expect(first).toBeDefined()
      expect(first!.max_depth).toBe(4)
      expect(first!.max_direct_children).toBe(2)
      expect(first!.current_children).toBe(0)
      expect(first!.remaining_direct_children).toBe(2)
      // The persisted authority depth the admission check adds 1 to.
      expect(first!.depth).toBe(1)
      expect(first!.remaining_depth).toBe(3)

      // Two children fill the direct-child capacity from the same collab_agents count.
      for (let i = 0; i < 2; i++) {
        const child = await callCollaborationLifecycle(
          "register",
          { ...common, parent_session_id: parentSession, objective: `capacity child ${i}`, session_id: `capacity-child-${i}` },
          { env: setupEnv.env },
        )
        expect(child.success).toBe(true)
      }
      const second = await readDelegationCapacity(engagement, parentSession, { env: setupEnv.env })
      expect(second!.current_children).toBe(2)
      expect(second!.remaining_direct_children).toBe(0)
    } finally {
      setupEnv.restore()
    }
  })

  test("a bound root session with no authority record yet reports no record (record_found=false)", async () => {
    // A bound root reaches its first prompt before its first delegation creates
    // the root record. The capacity command must say record_found=false and
    // still report the configured limits, so prompt.ts can derive the effective
    // root depth (0) instead of omitting depth while calling capacity available.
    const setupEnv = setup()
    try {
      const engagement = setupEnv.engagementId
      // No `register` call: no collaboration record exists for this session.
      const capacity = await readDelegationCapacity(engagement, "unregistered-root", { env: setupEnv.env })
      expect(capacity).toBeDefined()
      expect(capacity!.record_found).toBe(false)
      expect(capacity!.depth).toBeNull()
      expect(capacity!.remaining_depth).toBeNull()
      expect(capacity!.max_depth).toBe(4)
      expect(capacity!.max_direct_children).toBe(2)
      expect(capacity!.current_children).toBe(0)
    } finally {
      setupEnv.restore()
    }
  })

  test("a real bridge failure for a valid bound session returns undefined (unknown)", async () => {
    const setupEnv = setup()
    try {
      // Valid engagement id, but point the helper at a nonexistent interpreter so
      // the Python authority genuinely cannot be reached — not the empty-id guard.
      const broken = { ...setupEnv.env, ARGUS_PYTHON: "/nonexistent/python-does-not-exist" }
      const result = await readDelegationCapacity(setupEnv.engagementId, "capacity-parent", {
        env: broken,
        timeoutMs: 5_000,
      })
      expect(result).toBeUndefined()
    } finally {
      setupEnv.restore()
    }
  })
})
