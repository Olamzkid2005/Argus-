/**
 * Fixtures for skill-subsystem tests.
 *
 * The import and discovery tests run against the real imported library, because
 * a mock index proves nothing about the collection Argus actually ships. These
 * helpers build a tiny throwaway library for the loader/recovery edge cases
 * where a real document must be tampered with, deleted or oversized.
 */

import { createHash } from "crypto"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { SKILL_INDEX_SCHEMA_VERSION, SKILL_LIBRARY_FORMAT_VERSION } from "../../../../src/argus/skills/types"
import type { SkillLibraryIndex, SkillRecord } from "../../../../src/argus/skills/types"

export interface FixtureSkill {
  id: string
  name: string
  body: string
  category?: string
  cluster?: string
  licence?: string
  extraFiles?: Record<string, string>
  description?: string
  keywords?: string[]
  phases?: string[]
  triggers?: string[]
  technologies?: string[]
  concepts?: string[]
  relatedCapabilities?: string[]
  tier?: "elite" | "strong" | "usable"
  score?: number
}

export interface FixtureLibrary {
  root: string
  index: SkillLibraryIndex
  cleanup: () => void
}

const LIBRARY_VERSION = "fixture@000000000000"

function sha256(text: string): string {
  return createHash("sha256").update(Buffer.from(text, "utf-8")).digest("hex")
}

export function makeFixtureLibrary(skills: FixtureSkill[]): FixtureLibrary {
  const root = mkdtempSync(join(tmpdir(), "argus-skill-fixture-"))
  const records: SkillRecord[] = []

  for (const skill of skills) {
    const dir = join(root, skill.id)
    mkdirSync(dir, { recursive: true })
    const files = [{ path: "SKILL.md", text: skill.body }, ...Object.entries(skill.extraFiles ?? {}).map(([path, text]) => ({ path, text }))]
    const fileRefs = files.map((file) => {
      writeFileSync(join(dir, file.path), file.text, "utf-8")
      const bytes = Buffer.from(file.text, "utf-8")
      return { path: file.path, sha256: sha256(file.text), bytes: bytes.byteLength }
    })
    records.push({
      id: skill.id,
      name: skill.name,
      category: skill.category ?? "web-exploit",
      cluster: skill.cluster ?? "test-cluster",
      description: skill.description ?? `${skill.name} test skill`,
      triggers: skill.triggers ?? [],
      keywords: skill.keywords ?? [skill.name.toLowerCase()],
      technologies: skill.technologies ?? [],
      concepts: skill.concepts ?? [],
      phases: skill.phases ?? ["vuln_scan"],
      relatedCapabilities: skill.relatedCapabilities ?? [],
      tier: skill.tier ?? "strong",
      score: skill.score ?? 20,
      entry: "SKILL.md",
      files: fileRefs,
      contentHash: fileRefs[0].sha256,
      source: {
        repository: "fixture/fixture",
        licence: skill.licence ?? "MIT",
      },
    })
  }

  const index: SkillLibraryIndex = {
    schemaVersion: SKILL_INDEX_SCHEMA_VERSION,
    libraryVersion: LIBRARY_VERSION,
    upstream: {
      repository: "https://example.test/fixture",
      defaultBranch: "main",
      commit: "0".repeat(40),
      commitDate: "2026-01-01T00:00:00Z",
      importedAt: "2026-01-01T00:00:00Z",
      upstreamSkillCount: records.length,
      upstreamRepositoryCount: 1,
    },
    skillCount: records.length,
    categories: records.reduce<Record<string, number>>((acc, record) => {
      acc[record.category] = (acc[record.category] ?? 0) + 1
      return acc
    }, {}),
    licences: { MIT: records.length },
    skills: records,
  }

  writeFileSync(join(root, "argus-index.json"), JSON.stringify(index, null, 2), "utf-8")
  writeFileSync(
    join(root, "SOURCE.json"),
    JSON.stringify(
      {
        schemaVersion: SKILL_LIBRARY_FORMAT_VERSION,
        libraryVersion: LIBRARY_VERSION,
        upstream: index.upstream,
      },
      null,
      2,
    ),
    "utf-8",
  )
  writeFileSync(
    join(root, "CONTENT-MANIFEST.jsonl"),
    records
      .flatMap((record) => record.files.map((file) => JSON.stringify({ path: `${record.id}/${file.path}`, sha256: file.sha256, bytes: file.bytes })))
      .join("\n") + "\n",
    "utf-8",
  )
  writeFileSync(join(root, "EXCLUSIONS.tsv"), "collection_dir\tcategory\trepo\tlicence\tstatus\treason\tupstream_path\n", "utf-8")

  return {
    root,
    index,
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  }
}

/** Run `fn` with `ARGUS_SKILL_LIBRARY` pointed at a fixture, restoring it after. */
export async function withLibraryEnv<T>(root: string, fn: () => Promise<T> | T): Promise<T> {
  const previous = process.env["ARGUS_SKILL_LIBRARY"]
  process.env["ARGUS_SKILL_LIBRARY"] = root
  try {
    return await fn()
  } finally {
    if (previous === undefined) delete process.env["ARGUS_SKILL_LIBRARY"]
    else process.env["ARGUS_SKILL_LIBRARY"] = previous
  }
}

/** Temporarily disable or configure skill discovery for one test. */
export async function withEnv<T>(vars: Record<string, string | undefined>, fn: () => Promise<T> | T): Promise<T> {
  const previous = new Map<string, string | undefined>()
  for (const [key, value] of Object.entries(vars)) {
    previous.set(key, process.env[key])
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  try {
    return await fn()
  } finally {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}
