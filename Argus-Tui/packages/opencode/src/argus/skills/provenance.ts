/**
 * Provenance helpers for imported skills.
 *
 * Imported documents are third-party material. Every place that presents a
 * skill — a log line, a checkpoint, a report — can name its source repository,
 * licence and pinned revision rather than implying Argus authored it.
 */

import type { SkillRecord, SkillSourceRef } from "./types"

/** "kartikus/kartoos (MIT) @ fbb71ec0c656" — a compact, complete citation. */
export function describeSource(record: Pick<SkillRecord, "source">): string {
  const source = record.source
  const revision = source.pinnedCommit ? ` @ ${source.pinnedCommit.slice(0, 12)}` : ""
  return `${source.repository} (${source.licence})${revision}`
}

/** Multi-line attribution block, safe to render in reports. */
export function attributionLines(source: SkillSourceRef): string[] {
  const lines = [`Source: ${source.repository}`]
  if (source.pathInRepo) lines.push(`Original path: ${source.pathInRepo}`)
  if (source.pinnedCommit) lines.push(`Pinned commit: ${source.pinnedCommit}`)
  lines.push(`Licence: ${source.licence}`)
  if (source.link) lines.push(`Upstream: ${source.link}`)
  return lines
}

/** True when a persisted reference still matches the record in the library. */
export function referenceMatches(
  ref: { contentHash: string; libraryVersion?: string },
  record: SkillRecord,
  libraryVersion: string,
): { ok: boolean; reason?: string } {
  if (ref.libraryVersion !== undefined && ref.libraryVersion !== libraryVersion) {
    return {
      ok: false,
      reason: `selected against library ${ref.libraryVersion} but the installed library is ${libraryVersion}`,
    }
  }
  if (ref.contentHash !== record.contentHash) {
    return { ok: false, reason: "content hash differs from the recorded selection" }
  }
  return { ok: true }
}
