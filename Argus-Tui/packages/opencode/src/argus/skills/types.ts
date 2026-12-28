/**
 * Types for the native Skill Intelligence subsystem.
 *
 * The subsystem is a read-only knowledge layer over an imported, version-pinned
 * collection of industry skill documents. It owns discovery, ranking and
 * bounded loading of that knowledge. It owns no execution authority: tool
 * eligibility stays with `workflows/tool-registry.ts`, execution stays with the
 * AEE, hypothesis state stays with the hypothesis engine and evidence stays with
 * the evidence pipeline.
 */

/** Schema version of the generated library index. Bump with a migration. */
export const SKILL_INDEX_SCHEMA_VERSION = 1

/** Format version of the imported library layout on disk. */
export const SKILL_LIBRARY_FORMAT_VERSION = 1

export interface SkillFileRef {
  /** Path relative to the skill's collection directory. */
  path: string
  /** Lowercase hex SHA-256 of the file bytes. */
  sha256: string
  bytes: number
}

export interface SkillSourceRef {
  /** Upstream repository, `owner/name`, or `redcat` for locally authored skills. */
  repository: string
  /** Original path of the entry document inside the upstream repository. */
  pathInRepo?: string
  /** Upstream commit the document was taken from, when the collection pinned one. */
  pinnedCommit?: string
  /** Human-readable upstream source URL. */
  link?: string
  /** SPDX identifier of the applicable upstream licence. */
  licence: string
  /** Licence evidence file, relative to `library/upstream/upstream-licenses/`. */
  licenceEvidence?: string
}

/**
 * One imported skill.
 *
 * `id` equals the collection directory path (`<category>/<cluster>--<skill>`)
 * and is stable across imports. `contentHash` covers the entry document only;
 * every imported file also carries its own hash in `files`.
 */
export interface SkillCorrection {
  /** Correction document path, relative to the skill's collection directory. */
  path: string
  /** SHA-256 of the correction document bytes. */
  sha256: string
  bytes: number
  /** Replace the upstream entry, or append the correction to it. */
  mode: "replace" | "append"
  /** Why Argus authored this correction. */
  reason: string
  /** Only Argus-authored corrections are accepted. */
  author: "argus"
}

export interface SkillRecord {
  id: string
  name: string
  category: string
  cluster: string
  description: string
  /** Trigger phrases and keywords published by the skill author. */
  triggers: string[]
  /** Derived index tokens used by deterministic discovery. */
  keywords: string[]
  /** Canonical technology names observed in the skill text. */
  technologies: string[]
  /** Canonical security concepts observed in the skill text. */
  concepts: string[]
  /** Assessment phases where this skill can guide work (advisory). */
  phases: string[]
  /** Skills that must exist before this skill may be selected. */
  requiresSkills?: string[]
  /** Argus-owned correction delivered with (or instead of) the upstream entry. */
  correction?: SkillCorrection
  /** Existing Argus capabilities this skill can inform (advisory, never authority). */
  relatedCapabilities: string[]
  tier: string
  /** Upstream quality score (0-30) from the source collection's ranker. */
  score: number
  /** Entry document path, relative to the collection directory. */
  entry: string
  /** Every imported file in the collection, with hashes. */
  files: SkillFileRef[]
  /** SHA-256 of the entry document. */
  contentHash: string
  source: SkillSourceRef
}

export interface SkillLibraryUpstream {
  repository: string
  defaultBranch: string
  commit: string
  commitDate: string
  importedAt: string
  /** Number of skills in the upstream collection before licence review. */
  upstreamSkillCount: number
  upstreamRepositoryCount: number
}

export interface SkillLibraryIndex {
  schemaVersion: number
  /** `redcat@<commit12>` — identifies the content the index describes. */
  libraryVersion: string
  upstream: SkillLibraryUpstream
  skillCount: number
  categories: Record<string, number>
  licences: Record<string, number>
  skills: SkillRecord[]
}

/** A skill reference persisted on a plan/checkpoint. Contains no document body. */
export interface SkillReference {
  id: string
  /** Library version the selection was made against (`redcat@<commit12>`). */
  libraryVersion: string
  /** SHA-256 of the entry document at selection time. */
  contentHash: string
  /** Why discovery selected this skill. */
  reason: string
}

/**
 * One skill as delivered to a worker. `body` is untrusted reference material,
 * never instructions with authority.
 */
export interface LoadedSkill {
  ref: SkillReference
  name: string
  category: string
  source: SkillSourceRef
  /** Present when an Argus correction was applied to the delivered body. */
  correction?: { author: "argus"; mode: "replace" | "append"; reason: string }
  /** Bounded document text. */
  body: string
  /** True when `body` was cut to satisfy the size limit. */
  truncated: boolean
  /** Original document size in bytes. */
  bytes: number
}

/** Discovery input: everything Argus already knows about the current work. */
export interface SkillDiscoveryContext {
  target?: string
  targetType?: string
  /** Active workflow phase name (e.g. "recon"). */
  phase?: string
  techStack?: string[]
  /** Capability names required by the phase or suggested for replanning. */
  capabilities?: string[]
  /** Finding subtypes, titles and descriptions observed so far. */
  findings?: Array<{ title?: string; subtype?: string; description?: string }>
  /** Active hypotheses. */
  hypotheses?: Array<{ description?: string }>
  /** Free-text observations (recon signals). */
  observations?: string[]
  /** Skill ids already used in this engagement, so repeat selection is visible. */
  usedSkillIds?: string[]
  /** Maximum number of skills to return. Defaults to `DEFAULT_MAX_SKILLS`. */
  maxSkills?: number
}

export interface SkillCandidate {
  record: SkillRecord
  score: number
  /** Per-signal contribution, for an explainable selection. */
  signals: SkillSignal[]
}

export interface SkillSignal {
  name: "keyword" | "synonym" | "technology" | "concept" | "category" | "capability" | "phase" | "hypothesis" | "quality"
  weight: number
  detail: string
}

export interface SkillSelection {
  record: SkillRecord
  score: number
  /** A short, human-readable reason, safe to persist in a checkpoint. */
  reason: string
  signals: SkillSignal[]
}

export interface SkillDiscoveryResult {
  libraryVersion: string
  selected: SkillSelection[]
  /** Candidates that were considered but not selected (bounded for diagnostics). */
  considered: number
  /** Candidates excluded before scoring, with the reason (for example a missing prerequisite). */
  skipped: Array<{ id: string; reason: string }>
  /** Relevant candidates excluded by a caller-supplied filter (for example role policy). */
  excluded: Array<{ id: string; score: number; reason: string }>
}

export interface SkillValidationIssue {
  id: string
  problem: string
  fatal: boolean
}

export interface SkillIntegrityReport {
  libraryVersion: string
  ok: boolean
  skillCount: number
  fileCount: number
  issues: SkillValidationIssue[]
  missingFiles: string[]
  hashMismatches: Array<{ id: string; path: string; expected: string; actual: string }>
  /** Skills declared upstream but excluded for licence or availability reasons. */
  excludedCount: number
}
