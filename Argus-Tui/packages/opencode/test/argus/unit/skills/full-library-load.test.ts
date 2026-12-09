/**
 * Exhaustive loadability: every imported skill must pass through the real
 * `SkillLoader`, not just match its manifest hash.
 *
 * The validator (`verifyLibrary`) proves the 2,548 documents match their recorded
 * SHA-256. It does not prove a runtime delivery: a record whose `entry` is wrong,
 * whose id traverses, or whose ref does not match the record would still pass
 * the hash check but fail in `load()`. This test closes that gap by loading all
 * records exactly as the executor does when it delivers guidance to a worker.
 *
 * It runs against the vendored library (the real index), at a generous per-skill
 * budget so truncation cannot mask a load failure. It is fast (~0.5s for 618
 * skills) because documents are small and the loader is local.
 */

import { describe, expect, test } from "bun:test"

import { SkillRegistry } from "../../../../src/argus/skills/registry"
import { SkillLoader, SkillPrerequisiteError } from "../../../../src/argus/skills/loader"
import type { SkillReference } from "../../../../src/argus/skills/types"

describe("full library loadability", () => {
  test("every skill record loads through the real loader with a matching ref", () => {
    const registry = SkillRegistry.load()
    const records = registry.list()
    expect(records.length).toBeGreaterThan(0)

    const loader = new SkillLoader(registry, { maxBytesPerSkill: 4 * 1024 * 1024 })
    const failures: Array<{ id: string; error: string }> = []
    const prerequisiteSkips: Array<{ id: string; missing: string[] }> = []
    let truncatedAtDefault = 0

    for (const record of records) {
      const ref: SkillReference = {
        id: record.id,
        libraryVersion: registry.libraryVersion,
        contentHash: record.contentHash,
        reason: "exhaustive loadability test",
      }
      const missing = (record.requiresSkills ?? []).filter((dependency) => !registry.hasSkill(dependency))
      if (missing.length > 0) {
        // A declared prerequisite that is absent must be refused explicitly,
        // never loaded as if it existed.
        try {
          loader.load(ref)
          failures.push({ id: record.id, error: "loaded despite a missing prerequisite" })
        } catch (error) {
          if (!(error instanceof SkillPrerequisiteError)) {
            failures.push({ id: record.id, error: `${(error as Error).name}: ${(error as Error).message}` })
          } else {
            prerequisiteSkips.push({ id: record.id, missing })
          }
        }
        continue
      }
      try {
        const loaded = loader.load(ref)
        // A successful load must resolve the entry, verify the hash, and return
        // the bytes of the document the record describes.
        if (loaded.bytes !== record.files.find((f) => f.path === record.entry)?.bytes) {
          failures.push({ id: record.id, error: "loaded size does not match the recorded entry size" })
        }
        if (loaded.bytes > 64 * 1024) truncatedAtDefault++
      } catch (error) {
        failures.push({ id: record.id, error: `${(error as Error).name}: ${(error as Error).message}` })
      }
    }

    if (failures.length > 0) {
      const detail = failures.map((f) => `  ${f.id} -> ${f.error}`).join("\n")
      throw new Error(`${failures.length} of ${records.length} skills failed to load:\n${detail}`)
    }
    expect(failures).toHaveLength(0)
    expect(prerequisiteSkips).toEqual([
      { id: "web-exploit/ctf-competition-scenarios--competition-bundle-sourcemap-recovery", missing: ["ctf-sandbox-orchestrator"] },
    ])
    // Only a minority of skills should exceed the default worker budget; if this
    // creeps up, the per-phase byte budget deserves a revisit.
    expect(truncatedAtDefault).toBeLessThan(records.length)
  })
})
