/**
 * On-demand, hash-verified skill loading.
 *
 * Metadata discovery is cheap; this is the only place a document body is read.
 * Every read is verified against the content hash recorded when the skill was
 * selected, so a modified or swapped document is refused instead of being used
 * as if it were the one the plan was built on.
 *
 * Path safety: the resolved file must live inside the library root, symlinks
 * are followed once and re-checked, and `..` in a record id or entry is
 * rejected. Nothing here executes the document.
 */

import { createHash } from "crypto"
import { existsSync, readFileSync, realpathSync, statSync } from "fs"
import { isAbsolute, join, relative, sep } from "path"

import type { SkillRegistry } from "./registry"
import { referenceMatches } from "./provenance"
import type { LoadedSkill, SkillRecord, SkillReference } from "./types"

export const DEFAULT_MAX_BYTES_PER_SKILL = 64 * 1024
export const DEFAULT_MAX_TOTAL_BYTES = 160 * 1024

export class SkillNotFoundError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SkillNotFoundError"
  }
}

export class SkillIntegrityError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SkillIntegrityError"
  }
}

export class SkillVersionMismatchError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SkillVersionMismatchError"
  }
}

export class SkillPrerequisiteError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SkillPrerequisiteError"
  }
}

export interface LoadOptions {
  /** Maximum document bytes delivered for one skill. */
  maxBytesPerSkill?: number
  /** Maximum combined bytes delivered to one worker. */
  maxTotalBytes?: number
  /** Skip hash verification (only for diagnostics commands). Default: verify. */
  verifyHash?: boolean
}

export interface SkillBundle {
  skills: LoadedSkill[]
  totalBytes: number
  /**
   * Explicit problems for skills that could not be delivered. The caller must
   * report these; they are never silent omissions.
   */
  problems: string[]
}

export class SkillLoader {
  private readonly cache = new Map<string, LoadedSkill>()

  constructor(
    private readonly registry: SkillRegistry,
    private readonly defaults: LoadOptions = {},
  ) {}

  /**
   * Load one selected skill.
   *
   * Throws `SkillVersionMismatchError` when the persisted reference was made
   * against a different library version or the content changed, and
   * `SkillIntegrityError` when the file on disk does not hash to the recorded
   * value. There is no fallback: a substituted document is worse than none.
   */
  load(ref: SkillReference, options: LoadOptions = {}): LoadedSkill {
    const record = this.registry.get(ref.id)
    if (!record) {
      throw new SkillNotFoundError(`skill ${ref.id} is not present in ${this.registry.libraryVersion}`)
    }
    const match = referenceMatches(ref, record, this.registry.libraryVersion)
    if (!match.ok) {
      if (ref.libraryVersion !== undefined && ref.libraryVersion !== this.registry.libraryVersion) {
        throw new SkillVersionMismatchError(`skill ${ref.id}: ${match.reason}`)
      }
      throw new SkillIntegrityError(`skill ${ref.id}: ${match.reason}`)
    }

    const missing = (record.requiresSkills ?? []).filter(
      (dependency) => !this.registry.hasSkill(dependency),
    )
    if (missing.length > 0) {
      throw new SkillPrerequisiteError(
        `skill ${record.id} requires unavailable skill(s): ${missing.join(", ")}`,
      )
    }

    const maxBytes = options.maxBytesPerSkill ?? this.defaults.maxBytesPerSkill ?? DEFAULT_MAX_BYTES_PER_SKILL
    const cacheKey = `${record.id}@${record.correction?.sha256 ?? record.contentHash}@${maxBytes}`
    const cached = this.cache.get(cacheKey)
    if (cached) return { ...cached }

    const path = this.resolveEntryPath(record)
    const upstreamBytes = readFileSync(path)
    const verify = options.verifyHash ?? this.defaults.verifyHash ?? true
    if (verify) {
      const actual = createHash("sha256").update(upstreamBytes).digest("hex")
      if (actual !== record.contentHash) {
        throw new SkillIntegrityError(
          `skill ${record.id}: document hash ${actual.slice(0, 12)} does not match recorded ${record.contentHash.slice(0, 12)}`,
        )
      }
    }

    // An Argus correction is verified independently. The upstream entry keeps
    // its original hash and provenance; the correction is what is delivered
    // (mode=replace) or appended to it (mode=append).
    let bytes = upstreamBytes
    let correction: LoadedSkill["correction"] | undefined
    if (record.correction) {
      const correctionPath = this.resolveCorrectionPath(record)
      const correctionBytes = readFileSync(correctionPath)
      if (verify) {
        const actual = createHash("sha256").update(correctionBytes).digest("hex")
        if (actual !== record.correction.sha256) {
          throw new SkillIntegrityError(
            `skill ${record.id}: correction hash ${actual.slice(0, 12)} does not match recorded ${record.correction.sha256.slice(0, 12)}`,
          )
        }
      }
      if (record.correction.mode === "replace") {
        bytes = correctionBytes
      } else {
        bytes = Buffer.concat([
          upstreamBytes,
          Buffer.from("\n\n--- ARGUS CORRECTION ---\n\n", "utf-8"),
          correctionBytes,
        ])
      }
      correction = {
        author: record.correction.author,
        mode: record.correction.mode,
        reason: record.correction.reason,
      }
    }

    const truncated = bytes.byteLength > maxBytes
    const body = truncated ? truncateUtf8(bytes, maxBytes) : bytes.toString("utf-8")
    const loaded: LoadedSkill = {
      ref: {
        id: record.id,
        libraryVersion: this.registry.libraryVersion,
        contentHash: record.contentHash,
        reason: ref.reason,
      },
      name: record.name,
      category: record.category,
      source: record.source,
      correction,
      body: truncated
        ? `${body}\n\n[TRUNCATED: original document is ${bytes.byteLength} bytes; only the first ${maxBytes} were delivered.]`
        : body,
      truncated,
      // The recorded entry size, not the delivered correction size. The field
      // describes the upstream document the ref was pinned to; callers that
      // need the delivered size can measure `body`.
      bytes: upstreamBytes.byteLength,
    }
    this.cache.set(cacheKey, loaded)
    return { ...loaded }
  }

  /**
   * Load several skills within a shared byte budget.
   *
   * A skill that cannot be delivered becomes an entry in `problems`; the rest
   * are still delivered so the worker is not left blind because one document
   * was unavailable. The caller decides whether partial guidance is acceptable
   * for the phase.
   */
  loadAll(refs: readonly SkillReference[], options: LoadOptions = {}): SkillBundle {
    const maxTotal = options.maxTotalBytes ?? this.defaults.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES
    const skills: LoadedSkill[] = []
    const problems: string[] = []
    let totalBytes = 0
    const consumed = new Set<string>()

    for (const ref of refs) {
      if (consumed.has(ref.id)) continue
      consumed.add(ref.id)
      let loaded: LoadedSkill
      try {
        loaded = this.load(ref, options)
      } catch (error) {
        problems.push(`${ref.id}: ${(error as Error).message}`)
        continue
      }
      if (totalBytes + loaded.body.length > maxTotal) {
        problems.push(
          `${ref.id}: skipped — delivering it would exceed the ${maxTotal}-byte skill context budget (${totalBytes} used)`,
        )
        continue
      }
      totalBytes += loaded.body.length
      skills.push(loaded)
    }
    return { skills, totalBytes, problems }
  }

  private resolveCorrectionPath(record: SkillRecord): string {
    const correction = record.correction
    if (!correction) throw new SkillIntegrityError(`skill ${record.id}: no correction declared`)
    if (correction.author !== "argus") {
      throw new SkillIntegrityError(`skill ${record.id}: correction is not Argus-authored`)
    }
    if (correction.mode !== "replace" && correction.mode !== "append") {
      throw new SkillIntegrityError(`skill ${record.id}: unknown correction mode`)
    }
    assertSafeSegment(record.id)
    assertSafeRelative(correction.path)
    const root = realpathSync(this.registry.libraryRoot)
    const absolute = join(root, record.id, correction.path)
    if (!existsSync(absolute)) {
      throw new SkillNotFoundError(`skill ${record.id}: correction ${correction.path} is missing on disk`)
    }
    const resolved = realpathSync(absolute)
    const rel = relative(root, resolved)
    if (rel.startsWith("..") || isAbsolute(rel)) {
      throw new SkillIntegrityError(`skill ${record.id}: correction escapes the library root`)
    }
    return resolved
  }

  private resolveEntryPath(record: SkillRecord): string {
    assertSafeSegment(record.id)
    assertSafeRelative(record.entry)
    const root = realpathSync(this.registry.libraryRoot)
    const absolute = join(root, record.id, record.entry)
    if (!existsSync(absolute)) {
      throw new SkillNotFoundError(`skill ${record.id}: entry document ${record.entry} is missing on disk`)
    }
    const stat = statSync(absolute)
    if (!stat.isFile()) {
      throw new SkillIntegrityError(`skill ${record.id}: entry ${record.entry} is not a regular file`)
    }
    const resolved = realpathSync(absolute)
    const rel = relative(root, resolved)
    if (rel.startsWith("..") || isAbsolute(rel)) {
      throw new SkillIntegrityError(`skill ${record.id}: entry ${record.entry} escapes the library root`)
    }
    return resolved
  }
}

/** Reject ids that could traverse or escape the library root. */
function assertSafeSegment(id: string): void {
  if (id.length === 0 || isAbsolute(id) || id.split(/[\\/]/).some((part) => part === ".." || part === ".")) {
    throw new SkillIntegrityError(`unsafe skill id: ${JSON.stringify(id)}`)
  }
}

function assertSafeRelative(path: string): void {
  if (path.length === 0 || isAbsolute(path) || path.split(/[\\/]/).some((part) => part === "..")) {
    throw new SkillIntegrityError(`unsafe skill document path: ${JSON.stringify(path)}`)
  }
}

function truncateUtf8(bytes: Buffer, maxBytes: number): string {
  let end = Math.min(maxBytes, bytes.byteLength)
  // Do not split a multi-byte code point: back off trailing continuation bytes.
  while (end > 0 && (bytes[end] & 0b1100_0000) === 0b1000_0000) end--
  let text = bytes.subarray(0, end).toString("utf-8")
  if (text.length > 0 && text.charCodeAt(text.length - 1) === 0xfffd) text = text.slice(0, -1)
  return text
}

/** True when the path is inside the library root (used by tests and CLI). */
export function isInsideLibrary(libraryRoot: string, path: string): boolean {
  const root = realpathSync(libraryRoot)
  const target = realpathSync(path)
  return target === root || target.startsWith(root + sep)
}
