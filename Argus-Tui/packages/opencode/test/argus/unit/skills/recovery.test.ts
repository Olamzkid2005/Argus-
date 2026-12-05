/**
 * Engagement continuity: skill references survive checkpointing, and recovery
 * refuses to substitute a different document when the library changed.
 */

import { describe, expect, test } from "bun:test"
import { readFileSync, writeFileSync } from "fs"
import { join } from "path"

import { buildCheckpoint } from "../../../../src/argus/engagement/checkpoint"
import type { EngagementState, PhaseRecord } from "../../../../src/argus/engagement/types"
import type { AssessmentPlan } from "../../../../src/argus/planner/types"
import { SkillRegistry } from "../../../../src/argus/skills/registry"
import { SkillLoader, SkillVersionMismatchError } from "../../../../src/argus/skills/loader"
import type { SkillLibraryIndex, SkillReference } from "../../../../src/argus/skills/types"
import { makeFixtureLibrary } from "./helpers"

const CREATED = "2026-01-01T00:00:00.000Z"
const NOW = "2026-01-01T00:05:00.000Z"

function engagement(): EngagementState {
  return {
    id: "ENG-SKILL",
    target: "https://example.com",
    workflow: "assessment",
    workflowVersion: 1,
    status: "INTERRUPTED",
    schemaVersion: 1,
    storageVersion: 2,
    version: 1,
    createdAt: CREATED,
    updatedAt: NOW,
  }
}

function planWith(skills: SkillReference[]): AssessmentPlan {
  return {
    workflow: "assessment",
    phases: [
      {
        phaseId: "phase-recon",
        name: "recon",
        workflowName: "assessment",
        target: "https://example.com",
        requiredCapabilities: ["web_recon" as never],
        config: { skills },
        previousPhaseResults: [],
        toolExecution: "sequential",
      },
    ],
    errorRecovery: { "phase-recon": "skip_and_continue" },
    planCreatedAt: CREATED,
  }
}

function phaseRecord(): PhaseRecord {
  return {
    id: "phase-recon",
    engagementId: "ENG-SKILL",
    name: "recon",
    status: "IN_PROGRESS",
    capabilities: new Set(["web_recon"]),
    startedAt: CREATED,
  } as unknown as PhaseRecord
}

function checkpointFor(plan: AssessmentPlan) {
  return buildCheckpoint({
    engagement: engagement(),
    plan,
    phases: [phaseRecord()],
    scope: ["https://example.com"],
    budgetUsage: {
      llmCalls: 0,
      llmFailures: 0,
      inputTokens: 0,
      outputTokens: 0,
      costUsd: 0,
      costKnown: true,
      toolCalls: 1,
      requestCount: 1,
    },
    now: new Date(NOW),
  })
}

describe("skill references in checkpoints", () => {
  test("references are persisted verbatim and no document body is stored", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--ckpt", name: "demo", body: "# document body\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const record = registry.get("web-exploit/demo--ckpt")!
      const refs: SkillReference[] = [
        {
          id: record.id,
          libraryVersion: registry.libraryVersion,
          contentHash: record.contentHash,
          reason: "technology: graphql",
        },
      ]
      const checkpoint = checkpointFor(planWith(refs))
      expect(checkpoint.plan.phases[0].config.skills).toEqual(refs)
      const serialized = JSON.stringify(checkpoint)
      expect(serialized).not.toContain("document body")
      expect(checkpoint.actions.length).toBe(1)
    } finally {
      fixture.cleanup()
    }
  })

  test("recovery loads exactly the pinned content", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--pin", name: "pin", body: "# pinned\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const record = registry.get("web-exploit/demo--pin")!
      const ref: SkillReference = {
        id: record.id,
        libraryVersion: registry.libraryVersion,
        contentHash: record.contentHash,
        reason: "recovery",
      }
      const checkpoint = checkpointFor(planWith([ref]))
      const persisted = (checkpoint.plan.phases[0].config.skills as SkillReference[])[0]
      const loaded = new SkillLoader(registry).load(persisted)
      expect(loaded.body).toContain("pinned")
      expect(loaded.ref.contentHash).toBe(record.contentHash)
      expect(loaded.ref.libraryVersion).toBe(registry.libraryVersion)
    } finally {
      fixture.cleanup()
    }
  })

  test("a library update does not silently change an in-progress engagement", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--update", name: "update", body: "# version one\n" }])
    try {
      const before = SkillRegistry.load(fixture.root)
      const record = before.get("web-exploit/demo--update")!
      const ref: SkillReference = {
        id: record.id,
        libraryVersion: before.libraryVersion,
        contentHash: record.contentHash,
        reason: "original selection",
      }
      checkpointFor(planWith([ref]))

      // Simulate a deliberate library update: new version, new content, new hash.
      const indexPath = join(fixture.root, "argus-index.json")
      const index = JSON.parse(readFileSync(indexPath, "utf-8")) as SkillLibraryIndex
      index.libraryVersion = "fixture@111111111111"
      index.skills[0].contentHash = "1".repeat(64)
      index.skills[0].files[0].sha256 = "1".repeat(64)
      writeFileSync(indexPath, JSON.stringify(index, null, 2), "utf-8")
      writeFileSync(join(fixture.root, "web-exploit/demo--update/SKILL.md"), "# version two\n", "utf-8")

      SkillRegistry.resetCache()
      const after = SkillRegistry.load(fixture.root)
      expect(after.libraryVersion).toBe("fixture@111111111111")
      // The old reference is refused explicitly; it is never mapped to v2.
      expect(() => new SkillLoader(after).load(ref)).toThrow(SkillVersionMismatchError)
      const bundle = new SkillLoader(after).loadAll([ref])
      expect(bundle.skills.length).toBe(0)
      expect(bundle.problems[0]).toContain("library")
      expect(bundle.problems[0]).toContain("fixture@111111111111")
    } finally {
      fixture.cleanup()
    }
  })

  test("a missing pinned version is reported, not replaced", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--gone", name: "gone", body: "# gone\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const bundle = new SkillLoader(registry).loadAll([
        {
          id: "web-exploit/no-such-skill",
          libraryVersion: registry.libraryVersion,
          contentHash: "0".repeat(64),
          reason: "stale",
        },
      ])
      expect(bundle.skills).toEqual([])
      expect(bundle.problems.length).toBe(1)
      expect(bundle.problems[0]).toContain("not present")
    } finally {
      fixture.cleanup()
    }
  })
})
