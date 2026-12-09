/**
 * Skill registry — lazy, read-only access to the imported library index.
 *
 * Startup cost is one JSON read of metadata. Skill documents are never read
 * here; the loader does that on demand, only for a skill that was selected.
 *
 * The registry is deliberately inert: it exposes metadata, it does not resolve
 * tools, capabilities or authorization. `relatedCapabilities` is advisory and
 * is never fed back into `ToolRegistry`.
 */

import { existsSync, readFileSync } from "fs"
import { dirname, join, resolve } from "path"
import { fileURLToPath } from "url"

import { checkIndexCompatibility, checkFormatCompatibility } from "./compatibility"
import type { SkillLibraryIndex, SkillRecord } from "./types"

/** Environment override for the library root (tests, packaged installs). */
export const SKILL_LIBRARY_ENV = "ARGUS_SKILL_LIBRARY"

export class SkillLibraryUnavailableError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SkillLibraryUnavailableError"
  }
}

/**
 * Locate the imported library.
 *
 * Resolution order:
 *  1. `ARGUS_SKILL_LIBRARY` (absolute or relative to cwd),
 *  2. `<package>/skills/library` resolved from this module,
 *  3. a walk up from this module for a `skills/library/argus-index.json`.
 *
 * Returns undefined when no library is installed. Callers treat that as "skills
 * unavailable" — it must never prevent an assessment from running.
 */
export function resolveLibraryRoot(startDir?: string): string | undefined {
  const override = process.env[SKILL_LIBRARY_ENV]
  if (override && override.trim() !== "") {
    const resolved = resolve(override)
    return existsSync(join(resolved, "argus-index.json")) ? resolved : undefined
  }
  let dir = startDir ?? dirname(fileURLToPath(import.meta.url))
  for (let depth = 0; depth < 8; depth++) {
    const candidate = join(dir, "skills", "library")
    if (existsSync(join(candidate, "argus-index.json"))) return candidate
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

interface LoadedIndex {
  root: string
  index: SkillLibraryIndex
  byId: Map<string, SkillRecord>
}

let cached: LoadedIndex | undefined
let cachedRoot: string | undefined

export class SkillRegistry {
  private readonly root: string
  private readonly index: SkillLibraryIndex
  private readonly byId: Map<string, SkillRecord>

  private constructor(loaded: LoadedIndex) {
    this.root = loaded.root
    this.index = loaded.index
    this.byId = loaded.byId
  }

  /**
   * Load and validate the library index, or return undefined when the library
   * is not installed. Throws only when a library is present but unusable —
   * that is an operator error worth surfacing.
   */
  static tryLoad(root?: string): SkillRegistry | undefined {
    const resolvedRoot = root ?? resolveLibraryRoot()
    if (!resolvedRoot) return undefined
    if (cached && cachedRoot === resolvedRoot) return new SkillRegistry(cached)
    const loaded = readIndex(resolvedRoot)
    cached = loaded
    cachedRoot = resolvedRoot
    return new SkillRegistry(loaded)
  }

  /** Load the library, failing loudly when it is absent. */
  static load(root?: string): SkillRegistry {
    const registry = SkillRegistry.tryLoad(root)
    if (!registry) {
      throw new SkillLibraryUnavailableError(
        root
          ? `no skill library at ${root}`
          : `no skill library installed (set ${SKILL_LIBRARY_ENV} or vendor skills/library)`,
      )
    }
    return registry
  }

  /** Forget the cached index — used by tests and after a deliberate update. */
  static resetCache(): void {
    cached = undefined
    cachedRoot = undefined
  }

  get libraryRoot(): string {
    return this.root
  }

  get libraryVersion(): string {
    return this.index.libraryVersion
  }

  get upstream(): SkillLibraryIndex["upstream"] {
    return this.index.upstream
  }

  get skillCount(): number {
    return this.index.skills.length
  }

  get categories(): Record<string, number> {
    return { ...this.index.categories }
  }

  get licences(): Record<string, number> {
    return { ...this.index.licences }
  }

  /** Every record, sorted by id. */
  list(): SkillRecord[] {
    return this.index.skills
  }

  get(id: string): SkillRecord | undefined {
    return this.byId.get(id)
  }

  /** True when a skill id or declared name exists in this library. */
  hasSkill(reference: string): boolean {
    const needle = reference.trim().toLowerCase()
    if (!needle) return false
    if (this.byId.has(reference)) return true
    return this.index.skills.some(
      (record) => record.name.toLowerCase() === needle || record.id.toLowerCase() === needle,
    )
  }

  /** Case-insensitive lookup by exact name, then by id suffix. */
  find(query: string): SkillRecord[] {
    const needle = query.trim().toLowerCase()
    if (needle === "") return []
    const results: SkillRecord[] = []
    for (const record of this.index.skills) {
      if (
        record.id.toLowerCase() === needle ||
        record.name.toLowerCase() === needle ||
        record.id.toLowerCase().includes(needle) ||
        record.name.toLowerCase().includes(needle)
      ) {
        results.push(record)
      }
    }
    return results.sort((a, b) => {
      const aExact = a.id.toLowerCase() === needle || a.name.toLowerCase() === needle ? 1 : 0
      const bExact = b.id.toLowerCase() === needle || b.name.toLowerCase() === needle ? 1 : 0
      if (aExact !== bExact) return bExact - aExact
      return a.id.localeCompare(b.id)
    })
  }

  /** Case-insensitive search across name, description, triggers and keywords. */
  search(query: string, limit = 25): SkillRecord[] {
    const tokens = query
      .toLowerCase()
      .split(/[^a-z0-9.+#_-]+/)
      .filter((t) => t.length > 1)
    if (tokens.length === 0) return []
    const scored: Array<{ record: SkillRecord; score: number }> = []
    for (const record of this.index.skills) {
      const haystack = `${record.name} ${record.id} ${record.description} ${record.keywords.join(" ")} ${record.triggers.join(" ")}`.toLowerCase()
      let score = 0
      for (const token of tokens) if (haystack.includes(token)) score++
      if (score > 0) scored.push({ record, score })
    }
    return scored
      .sort((a, b) => (b.score !== a.score ? b.score - a.score : a.record.id.localeCompare(b.record.id)))
      .slice(0, limit)
      .map((entry) => entry.record)
  }

  /** Skills that declare an advisory link to an Argus capability. */
  byCapability(capability: string): SkillRecord[] {
    return this.index.skills.filter((record) => record.relatedCapabilities.includes(capability))
  }

  /** Skills relevant to an assessment phase. */
  byPhase(phase: string): SkillRecord[] {
    return this.index.skills.filter((record) => record.phases.includes(phase))
  }
}

function readIndex(root: string): LoadedIndex {
  const indexPath = join(root, "argus-index.json")
  let parsed: SkillLibraryIndex
  try {
    parsed = JSON.parse(readFileSync(indexPath, "utf-8")) as SkillLibraryIndex
  } catch (error) {
    throw new SkillLibraryUnavailableError(`cannot read ${indexPath}: ${(error as Error).message}`)
  }
  const schema = checkIndexCompatibility(parsed.schemaVersion)
  if (!schema.compatible) throw new SkillLibraryUnavailableError(`incompatible skill library: ${schema.reason}`)

  const sourcePath = join(root, "SOURCE.json")
  if (existsSync(sourcePath)) {
    let source: { schemaVersion?: unknown }
    try {
      source = JSON.parse(readFileSync(sourcePath, "utf-8")) as { schemaVersion?: unknown }
    } catch (error) {
      throw new SkillLibraryUnavailableError(`cannot read ${sourcePath}: ${(error as Error).message}`)
    }
    const format = checkFormatCompatibility(source.schemaVersion)
    if (!format.compatible) throw new SkillLibraryUnavailableError(`incompatible skill library: ${format.reason}`)
  }

  if (!Array.isArray(parsed.skills) || parsed.skills.length === 0) {
    throw new SkillLibraryUnavailableError(`skill library index at ${root} contains no skills`)
  }
  const byId = new Map<string, SkillRecord>()
  for (const record of parsed.skills) {
    if (byId.has(record.id)) {
      throw new SkillLibraryUnavailableError(`skill library index has duplicate id ${record.id}`)
    }
    byId.set(record.id, record)
  }
  return { root, index: parsed, byId }
}
