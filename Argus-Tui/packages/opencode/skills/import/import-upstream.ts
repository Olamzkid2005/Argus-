#!/usr/bin/env bun
/**
 * Import the pinned RedCat skill collection into Argus.
 *
 * Usage:
 *   bun run skills/import/import-upstream.ts --source <redcat-checkout> --expect-commit <sha>
 *
 * The import is reproducible: for a given upstream commit and this policy it
 * writes the same skill directories, index and manifests. It never rewrites a
 * source document. It copies Markdown only (skill knowledge); executable
 * assets from upstream (shell/Python/JS helpers, binaries) are deliberately not
 * vendored and are accounted for in the import report.
 *
 * Licence handling is per-skill: a skill is imported only when its upstream
 * repository's licence evidence permits redistribution (see lib/licensing.json).
 * Everything else is recorded in EXCLUSIONS.tsv with the reason.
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
import { basename, dirname, join, relative, resolve } from "path"
import { fileURLToPath } from "url"

import { parseTsv } from "./lib/tsv"
import { decideLicence } from "./lib/licensing"
import { applyArgusLibraryOverrides } from "./lib/argus-overrides"
import { deriveMetadata, loadShortTokens } from "./lib/taxonomy"
import { renderExclusionsTsv, renderImportReport, renderLibraryReadme } from "./lib/report"
import type { ExcludedSkill, ImportSummary, LicenceTally } from "./lib/import-types"
import type {
  SkillFileRef,
  SkillLibraryIndex,
  SkillRecord,
  SkillSourceRef,
} from "../../src/argus/skills/types"
import { SKILL_INDEX_SCHEMA_VERSION, SKILL_LIBRARY_FORMAT_VERSION } from "../../src/argus/skills/types"

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..")
const LIBRARY_ROOT = join(PACKAGE_ROOT, "skills", "library")

interface Args {
  source: string
  expectCommit: string
  importedAt: string
  check: boolean
}

function parseArgs(argv: string[]): Args {
  const values = new Map<string, string>()
  let check = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--check") {
      check = true
      continue
    }
    if (arg.startsWith("--")) {
      const [key, inline] = arg.slice(2).split("=")
      values.set(key, inline ?? argv[++i] ?? "")
    }
  }
  const source = values.get("source")
  const expectCommit = values.get("expect-commit")
  if (!source || !expectCommit) {
    throw new Error("Usage: import-upstream.ts --source <redcat-checkout> --expect-commit <sha> [--imported-at <iso>] [--check]")
  }
  return {
    source: resolve(source),
    expectCommit,
    importedAt: values.get("imported-at") ?? new Date().toISOString(),
    check,
  }
}

function readText(path: string): string {
  return readFileSync(path, "utf-8")
}

function sha256(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex")
}

function* walk(root: string, includeHidden = false): Generator<string> {
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!includeHidden && entry.name.startsWith(".")) continue
    const full = join(root, entry.name)
    if (entry.isSymbolicLink()) continue
    if (entry.isDirectory()) yield* walk(full, includeHidden)
    else if (entry.isFile()) yield full
  }
}

function verifyUpstreamCommit(source: string, expected: string): void {
  const gitDir = join(source, ".git")
  if (!existsSync(gitDir)) {
    throw new Error(`${source} is not a git checkout — cannot verify the pinned commit`)
  }
  const head = readText(join(gitDir, "HEAD")).trim()
  let commit: string
  if (head.startsWith("ref:")) {
    const refPath = join(gitDir, head.slice(4).trim())
    if (existsSync(refPath)) commit = readText(refPath).trim()
    else {
      // Packed refs (shallow clones often only have these).
      const packed = readText(join(gitDir, "packed-refs"))
      const line = packed.split(/\r?\n/).find((l) => l.endsWith(` ${head.slice(4).trim()}`))
      if (!line) throw new Error(`Cannot resolve HEAD ${head}`)
      commit = line.split(" ")[0]
    }
  } else {
    commit = head
  }
  if (commit !== expected) {
    throw new Error(`Upstream HEAD ${commit} does not match pinned commit ${expected}`)
  }
}

function findEntry(collectionRoot: string, manifestSkill: string, manifestPath: string): string | undefined {
  const rootFiles = readdirSync(collectionRoot, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.toLowerCase().endsWith(".md"))
    .map((e) => e.name)
  const byManifest = manifestPath ? basename(manifestPath) : ""
  if (byManifest && rootFiles.some((f) => f.toLowerCase() === byManifest.toLowerCase())) {
    return rootFiles.find((f) => f.toLowerCase() === byManifest.toLowerCase())
  }
  const skillMd = rootFiles.find((f) => f.toLowerCase() === "skill.md")
  if (skillMd) return skillMd
  const named = rootFiles.find((f) => f.toLowerCase() === `${manifestSkill.toLowerCase()}.md`)
  if (named) return named
  return rootFiles.length === 1 ? rootFiles[0] : undefined
}

function main(): void {
  const args = parseArgs(process.argv.slice(2))
  const upstreamLibrary = join(args.source, "library")
  for (const required of ["INDEX.tsv", "MANIFEST.tsv", "LINKS.tsv", "LICENSES.tsv", "GAPS.tsv"]) {
    if (!existsSync(join(upstreamLibrary, required))) {
      throw new Error(`Upstream metadata file missing: library/${required}`)
    }
  }
  verifyUpstreamCommit(args.source, args.expectCommit)

  const indexPath = join(upstreamLibrary, "INDEX.tsv")
  const indexRows = parseTsv(readText(indexPath))
  const manifestRows = parseTsv(readText(join(upstreamLibrary, "MANIFEST.tsv")))
  const linkRows = parseTsv(readText(join(upstreamLibrary, "LINKS.tsv")))
  const licenceRows = parseTsv(readText(join(upstreamLibrary, "LICENSES.tsv")))
  const gapRows = parseTsv(readText(join(upstreamLibrary, "GAPS.tsv")))

  const manifestByDir = new Map(manifestRows.map((r) => [r.collection_dir, r]))
  const linkByDir = new Map(linkRows.map((r) => [r.collection_dir, r]))
  const licenceByRepo = new Map(licenceRows.map((r) => [r.repo, r]))

  const shortTokens = loadShortTokens(
    readText(join(args.source, "skills", "redcat", "scripts", "data", "domain_tokens.txt")),
  )

  const gitValue = (argsList: string[]): string => {
    try {
      const proc = Bun.spawnSync(["git", "-C", args.source, ...argsList], { stdout: "pipe", stderr: "pipe" })
      return proc.success ? new TextDecoder().decode(proc.stdout).trim() : ""
    } catch {
      return ""
    }
  }
  const commitDate = gitValue(["log", "-1", "--format=%cI"])
  const defaultBranch =
    gitValue(["symbolic-ref", "--short", "HEAD"]) || "main"

  const libraryVersion =
    `redcat@${args.expectCommit.slice(0, 12)}`
  const skills: SkillRecord[] = []
  const excluded: ExcludedSkill[] = []
  const licenceTally = new Map<string, LicenceTally>()
  const categories: Record<string, number> = {}
  let filesImported = 0
  let bytesImported = 0
  let nonMarkdownAssets = 0
  const dotPathMarkdown: string[] = []

  if (!args.check && existsSync(LIBRARY_ROOT)) {
    // The library tree is entirely generated from the pinned snapshot, so the
    // import is a clean rebuild: a skill excluded by a policy change cannot
    // survive from a previous run.
    rmSync(LIBRARY_ROOT, { recursive: true, force: true })
  }

  const fileManifest: Array<{ path: string; sha256: string; bytes: number }> = []

  for (const row of indexRows) {
    const collectionDir = row.collection_dir
    const category = row.category
    const manifest = manifestByDir.get(collectionDir)
    const licenceRow = licenceByRepo.get(row.repo)
    const licence = decideLicence({
      status: licenceRow ? licenceRow.status : "local",
      detected: licenceRow ? licenceRow.detected_license : "",
      localFile: licenceRow?.local_file,
    })
    const tally = licenceTally.get(licence.decision.licence) ?? {
      licence: licence.decision.licence,
      count: 0,
      redistributable: licence.decision.redistributable,
    }
    tally.count++
    licenceTally.set(licence.decision.licence, tally)

    if (!licence.decision.redistributable) {
      excluded.push({
        collectionDir,
        category,
        repo: row.repo,
        licence: licence.decision.licence,
        status: licence.status,
        reason: licence.decision.reason,
        upstreamPath: manifest?.path_in_repo ?? linkByDir.get(collectionDir)?.github_url,
      })
      continue
    }

    const sourceDir = join(upstreamLibrary, collectionDir)
    if (!existsSync(sourceDir)) {
      excluded.push({
        collectionDir,
        category,
        repo: row.repo,
        licence: licence.decision.licence,
        status: "missing-source",
        reason: "The upstream collection directory referenced by INDEX.tsv is absent from the pinned snapshot.",
        upstreamPath: manifest?.path_in_repo,
      })
      continue
    }

    const allFiles = [...walk(sourceDir, true)]
    for (const file of allFiles) {
      if (!file.toLowerCase().endsWith(".md")) nonMarkdownAssets++
    }
    // Dot-directories are tool configuration (`.claude/`, `.github/`), not skill
    // knowledge. Record each skipped Markdown file instead of dropping it silently.
    for (const file of allFiles) {
      const relPath = relative(sourceDir, file)
      if (!file.toLowerCase().endsWith(".md")) continue
      if (relPath.split("/").some((segment) => segment.startsWith("."))) {
        dotPathMarkdown.push(`${collectionDir}/${relPath}`)
      }
    }
    const markdownFiles = allFiles
      .filter((file) => file.toLowerCase().endsWith(".md"))
      .filter((file) => !relative(sourceDir, file).split("/").some((segment) => segment.startsWith(".")))
      .sort((a, b) => a.localeCompare(b))
    if (markdownFiles.length === 0) {
      excluded.push({
        collectionDir,
        category,
        repo: row.repo,
        licence: licence.decision.licence,
        status: "no-markdown",
        reason: "The collection directory contains no Markdown skill document to import.",
        upstreamPath: manifest?.path_in_repo,
      })
      continue
    }

    const entry = findEntry(sourceDir, manifest?.skill ?? basename(collectionDir).split("--").slice(-1)[0], manifest?.path_in_repo ?? "")
    if (!entry) {
      excluded.push({
        collectionDir,
        category,
        repo: row.repo,
        licence: licence.decision.licence,
        status: "no-entry-document",
        reason: "No unambiguous entry document (SKILL.md) could be identified.",
        upstreamPath: manifest?.path_in_repo,
      })
      continue
    }

    const entryText = readText(join(sourceDir, entry))
    const derived = deriveMetadata({
      collectionDir,
      name: manifest?.skill ?? basename(collectionDir),
      cluster: row.cluster,
      category,
      description: row.description,
      entryText,
      shortTokens,
    })

    const link = linkByDir.get(collectionDir)
    const source: SkillSourceRef = {
      repository: row.repo,
      pathInRepo: manifest?.path_in_repo ?? undefined,
      pinnedCommit: link?.pinned_commit && link.pinned_commit !== "-" ? link.pinned_commit : paramsPin(link?.note),
      link: link?.github_url ?? undefined,
      licence: licence.decision.licence,
      licenceEvidence: licence.evidenceFile
        ? relative(upstreamLibrary, join(upstreamLibrary, licence.evidenceFile))
        : undefined,
    }

    const files: SkillFileRef[] = []
    for (const file of markdownFiles) {
      const rel = relative(sourceDir, file)
      const bytes = readFileSync(file)
      const hash = sha256(bytes)
      files.push({ path: rel, sha256: hash, bytes: bytes.byteLength })
      filesImported++
      bytesImported += bytes.byteLength
      const dest = join(LIBRARY_ROOT, collectionDir, rel)
      if (!args.check) {
        mkdirSync(dirname(dest), { recursive: true })
        writeFileSync(dest, bytes)
      }
      fileManifest.push({ path: `${collectionDir}/${rel}`, sha256: hash, bytes: bytes.byteLength })
    }

    const entryHash = files.find((f) => f.path === entry)?.sha256
    if (!entryHash) throw new Error(`Entry document ${entry} missing from file list for ${collectionDir}`)

    skills.push({
      id: collectionDir,
      name: derived.name,
      category,
      cluster: row.cluster,
      description: row.description,
      triggers: derived.triggers,
      keywords: derived.keywords,
      technologies: derived.technologies,
      concepts: derived.concepts,
      phases: derived.phases,
      relatedCapabilities: derived.relatedCapabilities,
      tier: row.tier,
      score: Number(row.total) || 0,
      entry,
      files,
      contentHash: entryHash,
      source,
    })
    categories[category] = (categories[category] ?? 0) + 1
  }

  skills.sort((a, b) => a.id.localeCompare(b.id))
  fileManifest.sort((a, b) => a.path.localeCompare(b.path))

  const localCount = indexRows.filter((r) => r.repo === "redcat").length
  const repositoryCount = new Set(indexRows.map((r) => r.repo).filter((r) => r !== "redcat")).size
  const upstream = {
    repository: "https://github.com/aels/redcat",
    defaultBranch,
    commit: args.expectCommit,
    commitDate,
    importedAt: args.importedAt,
    upstreamSkillCount: indexRows.length,
    upstreamRepositoryCount: repositoryCount,
  }

  const summary: ImportSummary = {
    upstream,
    libraryVersion,
    counts: {
      declared: indexRows.length,
      manifest: manifestRows.length,
      repositories: repositoryCount,
      local: localCount,
      gaps: gapRows.length,
      imported: skills.length,
      excluded: excluded.length,
      files: filesImported,
      bytes: bytesImported,
    },
    licences: [...licenceTally.values()].sort((a, b) => b.count - a.count),
    categories,
    excluded,
    skippedAssets: { nonMarkdown: nonMarkdownAssets, dotPathMarkdown: dotPathMarkdown.sort() },
  }

  const index: SkillLibraryIndex = {
    schemaVersion: SKILL_INDEX_SCHEMA_VERSION,
    libraryVersion,
    upstream,
    skillCount: skills.length,
    categories,
    licences: Object.fromEntries(summary.licences.map((l) => [l.licence, l.count])),
    skills,
  }

  if (args.check) {
    const existingPath = join(LIBRARY_ROOT, "argus-index.json")
    if (!existsSync(existingPath)) throw new Error("No existing argus-index.json — nothing to check")
    const existing = JSON.parse(readText(existingPath)) as SkillLibraryIndex
    if (existing.skills.length !== skills.length) {
      throw new Error(`Drift: existing index has ${existing.skills.length} skills, re-derivation produced ${skills.length}`)
    }
    for (let i = 0; i < skills.length; i++) {
      if (existing.skills[i].id !== skills[i].id || existing.skills[i].contentHash !== skills[i].contentHash) {
        throw new Error(`Drift at ${skills[i].id}: index does not match the pinned upstream snapshot`)
      }
    }
    process.stdout.write(`Import check OK: ${skills.length} skills match ${libraryVersion}\n`)
    return
  }

  mkdirSync(LIBRARY_ROOT, { recursive: true })
  writeFileSync(join(LIBRARY_ROOT, "argus-index.json"), JSON.stringify(index, null, 2) + "\n")
  writeFileSync(
    join(LIBRARY_ROOT, "SOURCE.json"),
    JSON.stringify(
      {
        schemaVersion: SKILL_LIBRARY_FORMAT_VERSION,
        libraryVersion,
        upstream,
        importTool: "skills/import/import-upstream.ts",
        excluded: { count: excluded.length, file: "EXCLUSIONS.tsv" },
        notes: [
          "Only Markdown skill documents are vendored. Upstream executable assets are not imported.",
          "Per-skill licence decisions and exclusions are recorded in EXCLUSIONS.tsv and IMPORT-REPORT.md.",
        ],
      },
      null,
      2,
    ) + "\n",
  )
  writeFileSync(
    join(LIBRARY_ROOT, "CONTENT-MANIFEST.jsonl"),
    fileManifest.map((f) => JSON.stringify(f)).join("\n") + "\n",
  )
  writeFileSync(join(LIBRARY_ROOT, "EXCLUSIONS.tsv"), renderExclusionsTsv(excluded))
  writeFileSync(join(LIBRARY_ROOT, "IMPORT-REPORT.md"), renderImportReport(summary))
  writeFileSync(join(LIBRARY_ROOT, "README.md"), renderLibraryReadme(summary))

  // Preserve upstream metadata verbatim so exclusions stay auditable.
  const upstreamOut = join(LIBRARY_ROOT, "upstream")
  mkdirSync(upstreamOut, { recursive: true })
  for (const file of ["INDEX.tsv", "MANIFEST.tsv", "LINKS.tsv", "LICENSES.tsv", "GAPS.tsv", "INDEX.md", "INDEX.rank.json", "README.md"]) {
    const from = join(upstreamLibrary, file)
    if (existsSync(from)) cpSync(from, join(upstreamOut, file))
  }
  for (const file of ["NOTICE.md", "LICENSE"]) {
    const from = join(args.source, file)
    if (existsSync(from)) cpSync(from, join(upstreamOut, file))
  }
  if (existsSync(join(upstreamLibrary, "upstream-licenses"))) {
    cpSync(join(upstreamLibrary, "upstream-licenses"), join(upstreamOut, "upstream-licenses"), { recursive: true })
  }
  mkdirSync(join(upstreamOut, "data"), { recursive: true })
  for (const file of ["synonyms.tsv", "domain_tokens.txt"]) {
    const from = join(args.source, "skills", "redcat", "scripts", "data", file)
    if (existsSync(from)) cpSync(from, join(upstreamOut, "data", file))
  }

  // Argus-owned corrections and metadata re-derivation. These run after the
  // upstream import so they never alter a source document or its hash.
  applyArgusLibraryOverrides(LIBRARY_ROOT, join(PACKAGE_ROOT, "skills", "overlays"))

  process.stdout.write(
    `Imported ${skills.length} skills (${filesImported} documents, ${(bytesImported / 1e6).toFixed(1)} MB) from ${libraryVersion}\n` +
      `Excluded ${excluded.length} skills — see EXCLUSIONS.tsv\n`,
  )
}

/** The upstream LINKS note sometimes carries the pin; extract it when present. */
function paramsPin(note: string | undefined): string | undefined {
  if (!note) return undefined
  const match = note.match(/\b[0-9a-f]{40}\b/)
  return match ? match[0] : undefined
}

try {
  main()
} catch (error) {
  process.stderr.write(`Import failed: ${(error as Error).message}\n`)
  process.exitCode = 1
}
