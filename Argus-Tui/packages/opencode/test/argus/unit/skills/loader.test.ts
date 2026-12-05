/**
 * Loader tests: hash verification, path safety, bounds, caching and the
 * "no silent substitution" rule.
 */

import { describe, expect, test } from "bun:test"
import { readFileSync, rmSync, writeFileSync } from "fs"
import { join } from "path"

import { SkillRegistry } from "../../../../src/argus/skills/registry"
import { SkillLoader, SkillIntegrityError, SkillNotFoundError, SkillVersionMismatchError } from "../../../../src/argus/skills/loader"
import { validateIndex, verifyLibrary } from "../../../../src/argus/skills/validator"
import type { SkillLibraryIndex, SkillReference } from "../../../../src/argus/skills/types"
import { makeFixtureLibrary } from "./helpers"

function refFor(fixture: ReturnType<typeof makeFixtureLibrary>, id: string, patch?: Partial<SkillReference>): SkillReference {
  const record = fixture.index.skills.find((skill) => skill.id === id)!
  return {
    id,
    libraryVersion: fixture.index.libraryVersion,
    contentHash: record.contentHash,
    reason: "test",
    ...patch,
  }
}

describe("skill loader", () => {
  test("loads a selected document with its provenance intact", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--load", name: "demo", body: "# Demo\n\nOriginal content.\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const loaded = new SkillLoader(registry).load(refFor(fixture, "web-exploit/demo--load"))
      expect(loaded.body).toContain("Original content.")
      expect(loaded.truncated).toBe(false)
      expect(loaded.ref.contentHash).toBe(fixture.index.skills[0].contentHash)
      expect(loaded.source.licence).toBe("MIT")
    } finally {
      fixture.cleanup()
    }
  })

  test("rejects a missing document", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--gone", name: "gone", body: "# gone\n" }])
    try {
      rmSync(join(fixture.root, "web-exploit/demo--gone/SKILL.md"))
      const registry = SkillRegistry.load(fixture.root)
      expect(() => new SkillLoader(registry).load(refFor(fixture, "web-exploit/demo--gone"))).toThrow(SkillNotFoundError)
    } finally {
      fixture.cleanup()
    }
  })

  test("refuses a document whose hash changed", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--hash", name: "hash", body: "# original\n" }])
    try {
      writeFileSync(join(fixture.root, "web-exploit/demo--hash/SKILL.md"), "# swapped payload\n", "utf-8")
      const registry = SkillRegistry.load(fixture.root)
      expect(() => new SkillLoader(registry).load(refFor(fixture, "web-exploit/demo--hash"))).toThrow(SkillIntegrityError)
    } finally {
      fixture.cleanup()
    }
  })

  test("refuses a reference whose recorded hash differs from the index", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--ref", name: "ref", body: "# demo\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const ref = refFor(fixture, "web-exploit/demo--ref", { contentHash: "0".repeat(64) })
      expect(() => new SkillLoader(registry).load(ref)).toThrow(SkillIntegrityError)
    } finally {
      fixture.cleanup()
    }
  })

  test("refuses a reference pinned to a different library version", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--version", name: "version", body: "# demo\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const ref = refFor(fixture, "web-exploit/demo--version", { libraryVersion: "redcat@deadbeef" })
      expect(() => new SkillLoader(registry).load(ref)).toThrow(SkillVersionMismatchError)
    } finally {
      fixture.cleanup()
    }
  })

  test("rejects path traversal in a record entry path", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--trav", name: "trav", body: "# demo\n" }])
    try {
      const indexPath = join(fixture.root, "argus-index.json")
      const index = JSON.parse(readFileSync(indexPath, "utf-8")) as SkillLibraryIndex
      index.skills[0].entry = "../../../../etc/passwd"
      writeFileSync(indexPath, JSON.stringify(index, null, 2), "utf-8")
      const registry = SkillRegistry.load(fixture.root)
      expect(() =>
        new SkillLoader(registry).load({
          id: "web-exploit/demo--trav",
          libraryVersion: fixture.index.libraryVersion,
          contentHash: fixture.index.skills[0].contentHash,
          reason: "traversal attempt",
        }),
      ).toThrow(SkillIntegrityError)
    } finally {
      fixture.cleanup()
    }
  })

  test("rejects path traversal in a record id", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--id", name: "id", body: "# demo\n" }])
    try {
      const indexPath = join(fixture.root, "argus-index.json")
      const index = JSON.parse(readFileSync(indexPath, "utf-8")) as SkillLibraryIndex
      index.skills[0].id = "../../escape"
      writeFileSync(indexPath, JSON.stringify(index, null, 2), "utf-8")
      const registry = SkillRegistry.load(fixture.root)
      expect(() =>
        new SkillLoader(registry).load({
          id: "../../escape",
          libraryVersion: fixture.index.libraryVersion,
          contentHash: fixture.index.skills[0].contentHash,
          reason: "traversal attempt",
        }),
      ).toThrow(SkillIntegrityError)
    } finally {
      fixture.cleanup()
    }
  })

  test("bounds a large document and says that it was truncated", () => {
    const body = "# Big\n" + "x".repeat(5000)
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--big", name: "big", body }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const loaded = new SkillLoader(registry).load(refFor(fixture, "web-exploit/demo--big"), { maxBytesPerSkill: 500 })
      expect(loaded.truncated).toBe(true)
      expect(loaded.body).toContain("[TRUNCATED")
      expect(loaded.body.length).toBeLessThan(body.length)
    } finally {
      fixture.cleanup()
    }
  })

  test("caches a document within one loader", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--cache", name: "cache", body: "# cached\n" }])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const loader = new SkillLoader(registry)
      const ref = refFor(fixture, "web-exploit/demo--cache")
      expect(loader.load(ref).body).toContain("cached")
      rmSync(join(fixture.root, "web-exploit/demo--cache/SKILL.md"))
      expect(loader.load(ref).body).toContain("cached")
      expect(() => new SkillLoader(registry).load(ref)).toThrow(SkillNotFoundError)
    } finally {
      fixture.cleanup()
    }
  })

  test("loads several skills within a shared byte budget and reports what was skipped", () => {
    const fixture = makeFixtureLibrary([
      { id: "web-exploit/demo--one", name: "one", body: "a".repeat(400) },
      { id: "web-exploit/demo--two", name: "two", body: "b".repeat(400) },
    ])
    try {
      const registry = SkillRegistry.load(fixture.root)
      const loader = new SkillLoader(registry)
      const bundle = loader.loadAll(
        [refFor(fixture, "web-exploit/demo--one"), refFor(fixture, "web-exploit/demo--two")],
        { maxTotalBytes: 500 },
      )
      expect(bundle.skills.length).toBe(1)
      expect(bundle.problems.length).toBe(1)
      expect(bundle.problems[0]).toContain("budget")
    } finally {
      fixture.cleanup()
    }
  })
})

describe("index validation", () => {
  test("rejects an entry that is not among the recorded files", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--entry", name: "entry", body: "# demo\n" }])
    try {
      const indexPath = join(fixture.root, "argus-index.json")
      const index = JSON.parse(readFileSync(indexPath, "utf-8")) as SkillLibraryIndex
      index.skills[0].entry = "OTHER.md"
      writeFileSync(indexPath, JSON.stringify(index, null, 2), "utf-8")
      const issues = validateIndex(SkillRegistry.load(fixture.root))
      expect(issues.some((issue) => issue.problem.includes("entry document is not among"))).toBe(true)
    } finally {
      fixture.cleanup()
    }
  })

  test("treats an empty entry document as malformed", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--empty", name: "empty", body: "# demo\n" }])
    try {
      writeFileSync(join(fixture.root, "web-exploit/demo--empty/SKILL.md"), "", "utf-8")
      const report = verifyLibrary({ root: fixture.root })
      expect(report.ok).toBe(false)
      expect(report.issues.some((issue) => issue.problem === "entry document is empty")).toBe(true)
    } finally {
      fixture.cleanup()
    }
  })
})
