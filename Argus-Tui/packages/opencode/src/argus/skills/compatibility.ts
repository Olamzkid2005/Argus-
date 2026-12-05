/**
 * Compatibility checks between this Argus build and an imported library.
 *
 * The index schema and the on-disk format are versioned separately: the schema
 * describes the JSON Argus reads, the format describes the directory layout the
 * loader expects. A mismatch is refused rather than guessed at, so a newer
 * library dropped into an older build fails loudly instead of being
 * half-understood.
 */

import { SKILL_INDEX_SCHEMA_VERSION, SKILL_LIBRARY_FORMAT_VERSION } from "./types"

export interface LibraryCompatibility {
  compatible: boolean
  reason?: string
}

export function checkIndexCompatibility(schemaVersion: unknown): LibraryCompatibility {
  if (typeof schemaVersion !== "number") {
    return { compatible: false, reason: "library index has no numeric schemaVersion" }
  }
  if (schemaVersion !== SKILL_INDEX_SCHEMA_VERSION) {
    return {
      compatible: false,
      reason: `library index schema ${schemaVersion} is not supported by this build (expected ${SKILL_INDEX_SCHEMA_VERSION})`,
    }
  }
  return { compatible: true }
}

export function checkFormatCompatibility(formatVersion: unknown): LibraryCompatibility {
  if (typeof formatVersion !== "number") {
    return { compatible: false, reason: "library SOURCE.json has no numeric schemaVersion" }
  }
  if (formatVersion !== SKILL_LIBRARY_FORMAT_VERSION) {
    return {
      compatible: false,
      reason: `library format ${formatVersion} is not supported by this build (expected ${SKILL_LIBRARY_FORMAT_VERSION})`,
    }
  }
  return { compatible: true }
}
