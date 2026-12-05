/** Shared shapes between the importer and its report writers. */

import type { SkillLibraryUpstream } from "../../../src/argus/skills/types"

export interface ExcludedSkill {
  collectionDir: string
  category: string
  repo: string
  licence: string
  status: string
  reason: string
  upstreamPath?: string
}

export interface LicenceTally {
  licence: string
  count: number
  redistributable: boolean
}

export interface ImportSummary {
  upstream: SkillLibraryUpstream
  libraryVersion: string
  counts: {
    declared: number
    manifest: number
    repositories: number
    local: number
    gaps: number
    imported: number
    excluded: number
    files: number
    bytes: number
  }
  licences: LicenceTally[]
  categories: Record<string, number>
  excluded: ExcludedSkill[]
  /** Source assets deliberately not vendored, with counts so nothing disappears silently. */
  skippedAssets: {
    nonMarkdown: number
    dotPathMarkdown: string[]
  }
}
