/**
 * Public interface of the Skill Intelligence subsystem.
 *
 * Consumers outside this directory should import from here so the internal
 * module layout stays free to change.
 *
 * Authority boundary, restated because it is easy to blur:
 *   - This module discovers and loads *knowledge* (third-party documents).
 *   - `workflows/tool-registry.ts` decides which tools are eligible.
 *   - The executor and the Python AEE decide what actually runs and authorize
 *     it.
 *   - The evidence pipeline decides what is trusted.
 * Nothing exported here can change any of those decisions.
 */

export type {
  SkillRecord,
  SkillCorrection,
  SkillSourceRef,
  SkillFileRef,
  SkillReference,
  LoadedSkill,
  SkillDiscoveryContext,
  SkillDiscoveryResult,
  SkillSelection,
  SkillSignal,
  SkillCandidate,
  SkillIntegrityReport,
  SkillValidationIssue,
  SkillLibraryIndex,
  SkillLibraryUpstream,
} from "./types"
export { SKILL_INDEX_SCHEMA_VERSION, SKILL_LIBRARY_FORMAT_VERSION } from "./types"

export {
  SkillRegistry,
  SkillLibraryUnavailableError,
  resolveLibraryRoot,
  SKILL_LIBRARY_ENV,
} from "./registry"
export { SkillDiscovery, DEFAULT_MAX_SKILLS, DEFAULT_MIN_SCORE } from "./discovery"
export {
  SkillLoader,
  SkillNotFoundError,
  SkillIntegrityError,
  SkillVersionMismatchError,
  SkillPrerequisiteError,
  DEFAULT_MAX_BYTES_PER_SKILL,
  DEFAULT_MAX_TOTAL_BYTES,
  isInsideLibrary,
} from "./loader"
export { validateIndex, verifyLibrary, validateRecord } from "./validator"
export { describeSource, attributionLines, referenceMatches } from "./provenance"
export { checkIndexCompatibility, checkFormatCompatibility } from "./compatibility"
export { normaliseText, tokenize } from "./text"
export { sanitizeSkillExcerpt, renderLoadedSkillReference, renderPlanningSkillGuidance } from "./sanitize"
export type { RenderableSkill } from "./sanitize"
export {
  DEFAULT_SKILL_ROLE,
  normalizeSkillRole,
  skillPolicyForRole,
  roleAllowsSkillRecord,
  roleSkillDeniedReason,
} from "./policy"
export type { RoleSkillPolicy } from "./policy"

import { SkillRegistry } from "./registry"
import { SkillDiscovery } from "./discovery"
import { SkillLoader } from "./loader"
import type { SkillDiscoveryContext, SkillDiscoveryResult, SkillReference } from "./types"

/**
 * One-call helper for callers that do not want to manage registry lifetime.
 *
 * Returns an empty result when no library is installed, and never throws for
 * that reason: skills are optional guidance, and an assessment must run without
 * them.
 */
export function discoverSkills(context: SkillDiscoveryContext): SkillDiscoveryResult {
  const registry = SkillRegistry.tryLoad()
  if (!registry) return { libraryVersion: "", selected: [], considered: 0, skipped: [], excluded: [] }
  return new SkillDiscovery(registry).discover(context)
}

/** Load selected skills, reporting problems instead of throwing per skill. */
export function loadSkills(refs: readonly SkillReference[]) {
  const registry = SkillRegistry.tryLoad()
  if (!registry) {
    return {
      skills: [],
      totalBytes: 0,
      problems: ["skill library is not installed; continuing without skill guidance"],
    }
  }
  return new SkillLoader(registry).loadAll(refs)
}
