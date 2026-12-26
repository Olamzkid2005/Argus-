/**
 * Milestone 2 — engagement-scoped discovery sharing (AC2.4).
 *
 * Runs the real collaboration bridge against the real Python collaboration
 * store: a child publishes a discovery, a sibling and the parent read it, and a
 * session in a different engagement cannot see it.
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "child_process"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { PROJECT_ROOT } from "@/argus/shared/path"
import { resolveIntelligencePython } from "@/tool/argus-intelligence"
import { runCollaborationTool } from "@/tool/argus-collaboration"

function workersDir() {
  return join(PROJECT_ROOT, "argus-workers")
}

function openEngagement(env: Record<string, string>, target: string): string {
  const python = resolveIntelligencePython(env, workersDir())
  const stdout = execFileSync(
    python,
    [join(workersDir(), "tools", "run_engagement.py"), "--target", target, "--json"],
    { cwd: workersDir(), env, encoding: "utf-8" },
  )
  return String(JSON.parse(stdout).engagement_id)
}

function envFor(dir: string): Record<string, string> {
  const env: Record<string, string> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][]),
    ARGUS_RUN_DB: join(dir, "engagement.db"),
    ARGUS_DATA_DIR: join(dir, "data"),
    ARGUS_LOCAL_MODE: "1",
  }
  env.ARGUS_PYTHON = resolveIntelligencePython(env, workersDir())
  return env
}

function payload(outcome: { output?: string }): Record<string, any> {
  return JSON.parse(outcome.output ?? "{}") as Record<string, any>
}

describe("argus-collaboration engagement-scoped sharing", () => {
  test("AC2.4 — a child's discovery is readable by a sibling and the coordinator, but not across engagements", async () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-m2-sharing-"))
    const env = envFor(dir)
    try {
      const engagementA = openEngagement(env, "https://app.example.test")
      const engagementB = openEngagement(env, "https://other.example.test")
      const parent = "ses_coordinator"
      const recon = "ses_recon"
      const attacker = "ses_attacker"

      // Recon publishes under the coordinator.
      const published = await runCollaborationTool(
        {
          engagementId: engagementA,
          sessionId: recon,
          parentSessionId: parent,
          tool: "publish_discovery",
          arguments: {
            discovery_type: "endpoint",
            summary: "GET /api/partner/token returns a tenant-scoped JWT",
            evidence_refs: "evidence/partner-token.txt",
          },
        },
        { env },
      )
      expect(published.success).toBe(true)
      const discoveryId = String(payload(published).discovery?.id ?? "")
      expect(discoveryId).not.toBe("")

      // The sibling attacker sees it in the same engagement.
      const sibling = await runCollaborationTool(
        {
          engagementId: engagementA,
          sessionId: attacker,
          parentSessionId: parent,
          tool: "query_discoveries",
          arguments: { query: "partner" },
        },
        { env },
      )
      expect(sibling.success).toBe(true)
      const siblingRows = payload(sibling).discoveries ?? []
      expect(siblingRows.some((row: any) => row.id === discoveryId)).toBe(true)

      // The coordinator sees it too.
      const coordinator = await runCollaborationTool(
        {
          engagementId: engagementA,
          sessionId: parent,
          tool: "query_discoveries",
          arguments: { query: "partner" },
        },
        { env },
      )
      expect(coordinator.success).toBe(true)
      const coordinatorRows = payload(coordinator).discoveries ?? []
      expect(coordinatorRows.some((row: any) => row.id === discoveryId)).toBe(true)
      expect(coordinatorRows.find((row: any) => row.id === discoveryId)?.engagement_id).toBe(engagementA)

      // A session in another engagement cannot read it.
      const other = await runCollaborationTool(
        {
          engagementId: engagementB,
          sessionId: "ses_other_engagement",
          tool: "query_discoveries",
          arguments: { query: "partner" },
        },
        { env },
      )
      expect(other.success).toBe(true)
      expect((payload(other).discoveries ?? []).some((row: any) => row.id === discoveryId)).toBe(false)

      // The store also refuses to reuse an agent id that belongs to another
      // engagement, so a session id cannot be "carried over" across engagements.
      const reused = await runCollaborationTool(
        {
          engagementId: engagementB,
          sessionId: recon,
          tool: "query_discoveries",
          arguments: { query: "partner" },
        },
        { env },
      )
      expect(reused.success).toBe(false)
      expect(String(reused.error ?? "")).toContain("already used by another agent")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }, 120_000)
})
