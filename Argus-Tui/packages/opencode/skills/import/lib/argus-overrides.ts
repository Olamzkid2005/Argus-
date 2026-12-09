/**
 * Apply Argus-owned corrections and re-derive metadata on an imported library.
 *
 * The upstream import is immutable: every imported document keeps its original
 * path, bytes and SHA-256. Two Argus-owned operations run afterwards and are
 * reproducible from the pinned snapshot plus `skills/overlays/`:
 *
 *  1. `regenerateMetadata` re-runs the same derivation the importer uses. It
 *     fixes metadata defects (for example `java` matching `javascript`) without
 *     editing any document or file hash.
 *  2. `applyArgusCorrections` copies `skills/overlays/` into the library under
 *     `argus-correction/`, records each correction's own hash and marks whether
 *     it replaces or appends to the upstream entry. The upstream entry hash and
 *     provenance are never changed.
 *
 * Both functions are idempotent: running them twice produces identical output.
 */

import { createHash } from "crypto"
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "fs"
import { basename, dirname, join, relative, sep } from "path"

import { deriveMetadata, loadShortTokens } from "./taxonomy"
import type {
  SkillCorrection,
  SkillFileRef,
  SkillLibraryIndex,
  SkillRecord,
} from "../../../src/argus/skills/types"

interface CorrectionManifestEntry {
  id: string
  path: string
  mode: "replace" | "append"
  reason: string
}

interface CorrectionManifest {
  schemaVersion?: number
  corrections: CorrectionManifestEntry[]
}

export const CORRECTION_DIR = "argus-correction"

function sha256(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex")
}

function readIndex(libraryRoot: string): SkillLibraryIndex {
  const path = join(libraryRoot, "argus-index.json")
  return JSON.parse(readFileSync(path, "utf-8")) as SkillLibraryIndex
}

function writeIndex(libraryRoot: string, index: SkillLibraryIndex): void {
  writeFileSync(join(libraryRoot, "argus-index.json"), JSON.stringify(index, null, 2) + "\n")
}

function walkMarkdown(root: string): string[] {
  const out: string[] = []
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) out.push(full)
    }
  }
  walk(root)
  return out.sort((a, b) => a.localeCompare(b))
}

function writeContentManifest(libraryRoot: string, index: SkillLibraryIndex): void {
  const rows: string[] = []
  for (const record of index.skills) {
    for (const file of record.files) {
      rows.push(
        JSON.stringify({
          path: `${record.id}/${file.path}`,
          sha256: file.sha256,
          bytes: file.bytes,
        }),
      )
    }
  }
  // Preserve importer order (skill order, then file order). Sorting this file
  // rewrites every line when one correction is added.
  writeFileSync(join(libraryRoot, "CONTENT-MANIFEST.jsonl"), rows.join("\n") + "\n")
}

/**
 * Recompute Argus-facing metadata from the pinned documents.
 *
 * Only advisory fields are replaced: triggers, keywords, technologies,
 * concepts, phases, relatedCapabilities and requiresSkills. Identity, hashes,
 * file lists, provenance and corrections are untouched.
 */
export function regenerateMetadata(libraryRoot: string): { updated: number } {
  const index = readIndex(libraryRoot)
  const tokensPath = join(libraryRoot, "upstream", "data", "domain_tokens.txt")
  if (!existsSync(tokensPath)) {
    throw new Error(`cannot regenerate metadata: ${tokensPath} is missing`)
  }
  const shortTokens = loadShortTokens(readFileSync(tokensPath, "utf-8"))

  for (const record of index.skills) {
    const entryPath = join(libraryRoot, record.id, record.entry)
    if (!existsSync(entryPath)) {
      throw new Error(`cannot regenerate metadata for ${record.id}: ${entryPath} is missing`)
    }
    const derived = deriveMetadata({
      collectionDir: record.id,
      name: record.name,
      cluster: record.cluster,
      category: record.category,
      description: record.description,
      entryText: readFileSync(entryPath, "utf-8"),
      shortTokens,
    })
    record.triggers = derived.triggers
    record.keywords = derived.keywords
    record.technologies = derived.technologies
    record.concepts = derived.concepts
    record.phases = derived.phases
    record.relatedCapabilities = derived.relatedCapabilities
    // Omit an empty prerequisite list so the generated index only records a
    // dependency when one actually exists.
    if (derived.requiresSkills.length > 0) record.requiresSkills = derived.requiresSkills
    else delete record.requiresSkills
  }

  writeIndex(libraryRoot, index)
  return { updated: index.skills.length }
}

/**
 * Copy every Argus correction into the library and record its integrity hash.
 *
 * The correction's `sha256` is the hash of the entry document inside the
 * overlay directory (`SKILL.md`). Additional reference Markdown is copied and
 * recorded in `files` as well, so `argus skill verify` covers it.
 */
export function applyArgusCorrections(libraryRoot: string, overlaysRoot: string): { applied: number } {
  const manifestPath = join(overlaysRoot, "manifest.json")
  if (!existsSync(manifestPath)) {
    throw new Error(`correction manifest is missing: ${manifestPath}`)
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf-8")) as CorrectionManifest
  const index = readIndex(libraryRoot)
  const byId = new Map(index.skills.map((record) => [record.id, record]))

  for (const correction of manifest.corrections) {
    const record = byId.get(correction.id)
    if (!record) {
      throw new Error(`correction target ${correction.id} is not in the library`)
    }
    if (correction.mode !== "replace" && correction.mode !== "append") {
      throw new Error(`correction ${correction.id} has an unknown mode ${correction.mode}`)
    }
    const sourceDir = join(overlaysRoot, correction.path)
    if (!existsSync(sourceDir) || !statSync(sourceDir).isDirectory()) {
      throw new Error(`correction directory is missing: ${sourceDir}`)
    }
    const documents = walkMarkdown(sourceDir)
    const entry = documents.find((file) => basename(file).toLowerCase() === "skill.md")
    if (!entry) {
      throw new Error(`correction ${correction.id} has no SKILL.md entry document`)
    }

    const destination = join(libraryRoot, record.id, CORRECTION_DIR)
    rmSync(destination, { recursive: true, force: true })
    mkdirSync(destination, { recursive: true })

    const copied: SkillFileRef[] = []
    for (const document of documents) {
      const rel = relative(sourceDir, document).split(sep).join("/")
      const target = join(destination, rel)
      mkdirSync(dirname(target), { recursive: true })
      cpSync(document, target)
      const bytes = readFileSync(target)
      copied.push({
        path: `${CORRECTION_DIR}/${rel}`,
        sha256: sha256(bytes),
        bytes: bytes.byteLength,
      })
    }

    const entryRel = relative(sourceDir, entry).split(sep).join("/")
    const entryRef = copied.find((file) => file.path === `${CORRECTION_DIR}/${entryRel}`)
    if (!entryRef) throw new Error(`correction ${correction.id} could not be recorded`)

    record.files = record.files
      .filter((file) => file.path !== CORRECTION_DIR && !file.path.startsWith(`${CORRECTION_DIR}/`))
      .concat(copied)
    const marker: SkillCorrection = {
      path: entryRef.path,
      sha256: entryRef.sha256,
      bytes: entryRef.bytes,
      mode: correction.mode,
      reason: correction.reason,
      author: "argus",
    }
    record.correction = marker
  }

  writeIndex(libraryRoot, index)
  writeContentManifest(libraryRoot, index)

  const sourcePath = join(libraryRoot, "SOURCE.json")
  if (existsSync(sourcePath)) {
    const source = JSON.parse(readFileSync(sourcePath, "utf-8")) as Record<string, unknown>
    source.argusCorrections = manifest.corrections.length
    source.argusCorrectionIds = manifest.corrections.map((entry) => entry.id).sort()
    writeFileSync(sourcePath, JSON.stringify(source, null, 2) + "\n")
  }

  return { applied: manifest.corrections.length }
}

/** Convenience used by the import pipeline and the CLI. */
export function applyArgusLibraryOverrides(libraryRoot: string, overlaysRoot: string) {
  const metadata = regenerateMetadata(libraryRoot)
  const corrections = applyArgusCorrections(libraryRoot, overlaysRoot)
  return { ...metadata, ...corrections }
}
