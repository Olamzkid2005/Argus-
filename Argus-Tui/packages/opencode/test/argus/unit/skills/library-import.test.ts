/**
 * Import verification against the real, pinned skill collection.
 *
 * These assertions are deliberately about the shipped library, not a fixture:
 * they are what proves the import actually happened, covers every declared
 * skill, and did not quietly drop or relicense material.
 */

import { describe, expect, test } from "bun:test"
import { existsSync, readFileSync, rmSync, writeFileSync } from "fs"
import { join } from "path"

import { SkillRegistry, resolveLibraryRoot } from "../../../../src/argus/skills/registry"
import { verifyLibrary } from "../../../../src/argus/skills/validator"
import { parseTsv } from "../../../../skills/import/lib/tsv"
import { makeFixtureLibrary } from "./helpers"

/** The immutable upstream snapshot this library was imported from. */
const PINNED_COMMIT = "492d4788c30ed225f30d2a17ef907cdab9514cb6"
const DECLARED_SKILLS = 1687
const IMPORTED_SKILLS = 618
const EXCLUDED_SKILLS = DECLARED_SKILLS - IMPORTED_SKILLS
const PERMISSIVE_LICENCES = new Set(["MIT", "Apache-2.0", "Unlicense", "MulanPSL-2.0"])

const root = resolveLibraryRoot()!

function upstreamFile(name: string): string {
  return readFileSync(join(root, "upstream", name), "utf-8")
}

describe("imported skill library", () => {
  test("is present and pinned to the exact upstream commit", () => {
    expect(root).toBeDefined()
    const source = JSON.parse(readFileSync(join(root, "SOURCE.json"), "utf-8"))
    expect(source.upstream.repository).toBe("https://github.com/aels/redcat")
    expect(source.upstream.commit).toBe(PINNED_COMMIT)
    expect(source.libraryVersion).toBe(`redcat@${PINNED_COMMIT.slice(0, 12)}`)
  })

  test("accounts for every declared skill: imported + excluded = declared", () => {
    const index = JSON.parse(readFileSync(join(root, "argus-index.json"), "utf-8"))
    const exclusions = readFileSync(join(root, "EXCLUSIONS.tsv"), "utf-8")
      .split(/\r?\n/)
      .filter((line) => line.trim() !== "")
    expect(index.skillCount).toBe(IMPORTED_SKILLS)
    expect(index.skills.length).toBe(IMPORTED_SKILLS)
    expect(index.skills.length + (exclusions.length - 1)).toBe(DECLARED_SKILLS)
    expect(EXCLUDED_SKILLS).toBe(1069)
  })

  test("upstream inventory matches the collection's own metadata", () => {
    const index = parseTsv(upstreamFile("INDEX.tsv"))
    const manifest = parseTsv(upstreamFile("MANIFEST.tsv"))
    const links = parseTsv(upstreamFile("LINKS.tsv"))
    const gaps = parseTsv(upstreamFile("GAPS.tsv"))
    expect(index.length).toBe(DECLARED_SKILLS)
    expect(manifest.length).toBe(1685)
    expect(gaps.length).toBe(136)
    // The two local RedCat skills exist in the index but not the collected manifest.
    const local = index.filter((row) => row.repo === "redcat")
    expect(local.length).toBe(2)
    expect(new Set(links.map((row) => row.collection_dir)).size).toBe(links.length)
  })

  test("preserves the original category directory layout", () => {
    const index = JSON.parse(readFileSync(join(root, "argus-index.json"), "utf-8"))
    for (const category of Object.keys(index.categories)) {
      const dir = join(root, category)
      expect(existsSync(dir)).toBe(true)
    }
    // Original collection directories keep their upstream names.
    for (const record of index.skills.slice(0, 25)) {
      expect(record.id.startsWith(`${record.category}/`)).toBe(true)
      expect(existsSync(join(root, record.id, record.entry))).toBe(true)
    }
  })

  test("every imported skill keeps source, licence and content provenance", () => {
    const index = JSON.parse(readFileSync(join(root, "argus-index.json"), "utf-8"))
    const manifestDirs = new Set(parseTsv(upstreamFile("MANIFEST.tsv")).map((row) => row.collection_dir))
    for (const record of index.skills) {
      expect(record.source.repository.length).toBeGreaterThan(0)
      expect(PERMISSIVE_LICENCES.has(record.source.licence)).toBe(true)
      expect(record.contentHash).toMatch(/^[0-9a-f]{64}$/)
      expect(record.files.length).toBeGreaterThan(0)
      if (record.source.repository !== "redcat") {
        expect(manifestDirs.has(record.id)).toBe(true)
      }
    }
  })

  test("excludes copyleft, non-commercial and unlicensed material", () => {
    const index = JSON.parse(readFileSync(join(root, "argus-index.json"), "utf-8"))
    const licences = new Set(index.skills.map((record: { source: { licence: string } }) => record.source.licence))
    expect(licences.has("AGPL-3.0")).toBe(false)
    expect(licences.has("PolyForm-Noncommercial-1.0")).toBe(false)
    const exclusions = readFileSync(join(root, "EXCLUSIONS.tsv"), "utf-8")
    expect(exclusions).toContain("AGPL-3.0")
    expect(exclusions).toContain("NOASSERTION")
    expect(exclusions).toContain("PolyForm-Noncommercial-1.0")
  })

  test("index and content manifest agree, and every document hashes correctly", () => {
    const report = verifyLibrary({ root })
    expect(report.ok).toBe(true)
    expect(report.issues).toEqual([])
    expect(report.missingFiles).toEqual([])
    expect(report.hashMismatches).toEqual([])
    expect(report.excludedCount).toBe(EXCLUDED_SKILLS)
    expect(report.fileCount).toBeGreaterThan(IMPORTED_SKILLS)
  })

  test("original upstream metadata and licence evidence are preserved", () => {
    for (const file of ["INDEX.tsv", "MANIFEST.tsv", "LINKS.tsv", "LICENSES.tsv", "GAPS.tsv", "NOTICE.md", "LICENSE"]) {
      expect(existsSync(join(root, "upstream", file))).toBe(true)
    }
    expect(existsSync(join(root, "upstream", "upstream-licenses"))).toBe(true)
    const licences = parseTsv(upstreamFile("LICENSES.tsv"))
    const withEvidence = licences.filter((row) => row.status === "found")
    expect(withEvidence.length).toBeGreaterThan(60)
    for (const row of withEvidence) {
      expect(existsSync(join(root, "upstream", row.local_file))).toBe(true)
    }
  })
})

describe("library integrity detection", () => {
  test("reports a missing document instead of ignoring it", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--missing", name: "missing", body: "# demo\n" }])
    try {
      rmSync(join(fixture.root, "web-exploit/demo--missing/SKILL.md"))
      const registry = SkillRegistry.load(fixture.root)
      expect(registry.skillCount).toBe(1)
      const report = verifyLibrary({ root: fixture.root })
      expect(report.ok).toBe(false)
      expect(report.missingFiles).toContain("web-exploit/demo--missing/SKILL.md")
    } finally {
      fixture.cleanup()
    }
  })

  test("reports tampered content as a hash mismatch, never as valid", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--tamper", name: "tamper", body: "# original\n" }])
    try {
      writeFileSync(join(fixture.root, "web-exploit/demo--tamper/SKILL.md"), "# replaced\n", "utf-8")
      const report = verifyLibrary({ root: fixture.root })
      expect(report.ok).toBe(false)
      expect(report.hashMismatches.length).toBe(1)
      expect(report.hashMismatches[0].id).toBe("web-exploit/demo--tamper")
    } finally {
      fixture.cleanup()
    }
  })

  test("reports a content manifest that disagrees with the index", () => {
    const fixture = makeFixtureLibrary([{ id: "web-exploit/demo--manifest", name: "manifest", body: "# demo\n" }])
    try {
      writeFileSync(join(fixture.root, "CONTENT-MANIFEST.jsonl"), "", "utf-8")
      const report = verifyLibrary({ root: fixture.root })
      expect(report.ok).toBe(false)
      expect(report.issues.some((issue) => issue.id === "CONTENT-MANIFEST.jsonl")).toBe(true)
    } finally {
      fixture.cleanup()
    }
  })
})
