/**
 * Library validation and integrity verification.
 *
 * Two levels:
 *
 *  - `validateIndex()` is cheap and structural: it proves the metadata Argus
 *    reads is internally consistent (unique ids, safe paths, an entry that is
 *    one of the recorded files, a hash per file, an identifiable licence).
 *    Discovery relies on this having passed at import time.
 *
 *  - `verifyLibrary()` reads every imported document and checks its SHA-256.
 *    It is the operator-facing `argus skill verify` check and the import test,
 *    not a startup cost.
 *
 * Verification never repairs or substitutes content. A mismatch is reported.
 */

import { createHash } from "crypto"
import { existsSync, readFileSync } from "fs"
import { join } from "path"

import { SkillRegistry } from "./registry"
import type { SkillIntegrityReport, SkillRecord, SkillValidationIssue } from "./types"

const KNOWN_PHASES = new Set([
  "recon",
  "auth_detection",
  "api_discovery",
  "vuln_scan",
  "ai_testing",
  "verification",
  "reporting",
  "post_exploitation",
  "exploit",
])

export interface ValidationOptions {
  /** Read every document and hash it. Default true for `verify`, false for metadata checks. */
  verifyContent?: boolean
  /** Cap the number of individual issues reported (the report still fails). */
  maxIssues?: number
}

export function validateIndex(registry: SkillRegistry): SkillValidationIssue[] {
  const issues: SkillValidationIssue[] = []
  const seen = new Set<string>()

  for (const record of registry.list()) {
    const problem = (text: string, fatal = true) => issues.push({ id: record.id, problem: text, fatal })

    if (seen.has(record.id)) problem("duplicate skill id")
    seen.add(record.id)

    for (const field of ["id", "name", "category", "cluster", "entry", "contentHash", "tier"] as const) {
      if (typeof record[field] !== "string" || record[field].trim() === "") {
        problem(`missing required field '${field}'`)
      }
    }
    if (record.id.split(/[\\/]/).some((part) => part === ".." || part === "")) {
      problem("skill id contains an unsafe path segment")
    }
    if (record.entry.startsWith("/") || record.entry.split(/[\\/]/).includes("..")) {
      problem("entry path is unsafe")
    }
    // Exact case is required: lowercase skill.md exists in some upstream
    // archives and silently fails on case-sensitive filesystems.
    if (record.entry !== "SKILL.md") {
      problem("entry must be exactly SKILL.md (case-sensitive)")
    }
    if (!Array.isArray(record.files) || record.files.length === 0) {
      problem("skill declares no files")
    } else {
      if (!record.files.some((file) => file.path === record.entry)) {
        problem("entry document is not among the recorded files")
      }
      const entry = record.files.find((file) => file.path === record.entry)
      if (entry && entry.sha256 !== record.contentHash) {
        problem("contentHash does not match the recorded entry-file hash")
      }
      for (const file of record.files) {
        if (typeof file.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(file.sha256)) {
          problem(`file ${file.path} has no valid SHA-256`)
        }
        if (file.path.split(/[\\/]/).includes("..") || file.path.startsWith("/")) {
          problem(`file path is unsafe: ${file.path}`)
        }
      }
    }
    if (!record.source || !record.source.repository) {
      problem("missing source attribution")
    } else if (!record.source.licence) {
      problem("missing licence attribution")
    }
    if (record.correction) {
      const correction = record.correction
      if (correction.author !== "argus") problem("correction is not Argus-authored")
      if (correction.mode !== "replace" && correction.mode !== "append") {
        problem("correction has an unknown mode")
      }
      if (
        correction.path.startsWith("/") ||
        correction.path.split(/[\\/]/).includes("..") ||
        !/^[0-9a-f]{64}$/.test(correction.sha256)
      ) {
        problem("correction path or hash is invalid")
      }
      const correctionFile = record.files.find((file) => file.path === correction.path)
      if (!correctionFile) {
        problem("correction document is not among the recorded files")
      } else if (correctionFile.sha256 !== correction.sha256) {
        problem("correction hash does not match the recorded file hash")
      }
    }
    if (record.requiresSkills) {
      for (const dependency of record.requiresSkills) {
        if (typeof dependency !== "string" || dependency.trim() === "") {
          problem("requiresSkills contains an empty dependency")
        }
      }
    }
    for (const phase of record.phases) {
      if (!KNOWN_PHASES.has(phase)) problem(`unknown assessment phase '${phase}'`, false)
    }
    if (typeof record.score !== "number" || !Number.isFinite(record.score)) {
      problem("invalid quality score")
    }
  }
  return issues
}

export interface VerifyOptions extends ValidationOptions {
  /** Library root override; defaults to the discovered library. */
  root?: string
}

export function verifyLibrary(options: VerifyOptions = {}): SkillIntegrityReport {
  const registry = SkillRegistry.load(options.root)
  const issues = validateIndex(registry)
  const missingFiles: string[] = []
  const hashMismatches: SkillIntegrityReport["hashMismatches"] = []
  let fileCount = 0

  if (options.verifyContent !== false) {
    const root = registry.libraryRoot
    for (const record of registry.list()) {
      for (const file of record.files) {
        fileCount++
        const absolute = join(root, record.id, file.path)
        if (!existsSync(absolute)) {
          missingFiles.push(`${record.id}/${file.path}`)
          continue
        }
        const bytes = readFileSync(absolute)
        const actual = createHash("sha256").update(bytes).digest("hex")
        if (actual !== file.sha256) {
          hashMismatches.push({ id: record.id, path: file.path, expected: file.sha256, actual })
        }
        if (file.path === record.entry && bytes.byteLength === 0) {
          issues.push({ id: record.id, problem: "entry document is empty", fatal: true })
        }
      }
    }
  } else {
    for (const record of registry.list()) fileCount += record.files.length
  }

  const structural = verifyManifestAgainstIndex(registry, issues)
  const excluded = countExcluded(registry)
  const maxIssues = options.maxIssues ?? 50
  const ok = issues.every((issue) => !issue.fatal) && missingFiles.length === 0 && hashMismatches.length === 0 && structural

  return {
    libraryVersion: registry.libraryVersion,
    ok,
    skillCount: registry.skillCount,
    fileCount,
    issues: issues.slice(0, maxIssues),
    missingFiles: missingFiles.slice(0, maxIssues),
    hashMismatches: hashMismatches.slice(0, maxIssues),
    excludedCount: excluded,
  }
}

/**
 * Cross-check the generated index against the on-disk content manifest and the
 * pinned upstream identity. A library whose index no longer describes its files
 * is detected here even when each individual hash still matches.
 */
function verifyManifestAgainstIndex(registry: SkillRegistry, issues: SkillValidationIssue[]): boolean {
  let ok = true
  const root = registry.libraryRoot

  const sourcePath = join(root, "SOURCE.json")
  if (existsSync(sourcePath)) {
    try {
      const source = JSON.parse(readFileSync(sourcePath, "utf-8")) as {
        libraryVersion?: string
        upstream?: { commit?: string }
      }
      if (source.libraryVersion !== registry.libraryVersion) {
        issues.push({
          id: "SOURCE.json",
          problem: `libraryVersion ${source.libraryVersion} does not match index ${registry.libraryVersion}`,
          fatal: true,
        })
        ok = false
      }
      if (source.upstream?.commit !== registry.upstream.commit) {
        issues.push({
          id: "SOURCE.json",
          problem: "pinned upstream commit does not match the index",
          fatal: true,
        })
        ok = false
      }
    } catch (error) {
      issues.push({ id: "SOURCE.json", problem: `cannot parse: ${(error as Error).message}`, fatal: true })
      ok = false
    }
  } else {
    issues.push({ id: "SOURCE.json", problem: "missing upstream pin file", fatal: true })
    ok = false
  }

  const manifestPath = join(root, "CONTENT-MANIFEST.jsonl")
  if (existsSync(manifestPath)) {
    let manifestRows = 0
    const manifest = new Map<string, string>()
    for (const line of readFileSync(manifestPath, "utf-8").split(/\r?\n/)) {
      if (!line.trim()) continue
      try {
        const row = JSON.parse(line) as { path: string; sha256: string }
        manifest.set(row.path, row.sha256)
        manifestRows++
      } catch {
        issues.push({ id: "CONTENT-MANIFEST.jsonl", problem: "malformed manifest line", fatal: true })
        ok = false
      }
    }
    const indexedFiles = registry.list().flatMap((record) => record.files.map((f) => `${record.id}/${f.path}`))
    if (manifestRows !== indexedFiles.length) {
      issues.push({
        id: "CONTENT-MANIFEST.jsonl",
        problem: `manifest has ${manifestRows} files but the index declares ${indexedFiles.length}`,
        fatal: true,
      })
      ok = false
    }
    for (const record of registry.list()) {
      for (const file of record.files) {
        const key = `${record.id}/${file.path}`
        if (manifest.get(key) !== file.sha256) {
          issues.push({ id: record.id, problem: `content manifest disagrees on ${file.path}`, fatal: true })
          ok = false
        }
      }
    }
  } else {
    issues.push({ id: "CONTENT-MANIFEST.jsonl", problem: "missing content manifest", fatal: true })
    ok = false
  }

  return ok
}

function countExcluded(registry: SkillRegistry): number {
  const path = join(registry.libraryRoot, "EXCLUSIONS.tsv")
  if (!existsSync(path)) return 0
  const lines = readFileSync(path, "utf-8").split(/\r?\n/).filter((l) => l.trim() !== "")
  return Math.max(0, lines.length - 1)
}

/** Convenience for callers that only need the structural check. */
export function validateRecord(registry: SkillRegistry, record: SkillRecord): SkillValidationIssue[] {
  return validateIndex(registry).filter((issue) => issue.id === record.id)
}
