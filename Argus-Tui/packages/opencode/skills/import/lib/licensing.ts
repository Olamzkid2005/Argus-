/**
 * Redistribution policy for imported industry skill documents.
 *
 * The upstream collection aggregates material from 112 repositories. The
 * upstream project's root MIT licence covers only its own integration glue and
 * local skills (see library/NOTICE.md upstream). Every collected skill keeps
 * its source repository's licence, and a repository with no licence file grants
 * no redistribution right at all.
 *
 * This module is the single place that decides whether a skill may be copied
 * into the Argus repository. It is deliberately conservative: a missing or
 * unverifiable licence is an exclusion, not an assumption of permission.
 *
 * The policy is data, not code: `skills/import/lib/licensing.json` records the
 * decision for each detected licence so the outcome can be reviewed and audited
 * without reading TypeScript.
 */

import { readFileSync } from "fs"
import { dirname, join } from "path"
import { fileURLToPath } from "url"

export interface LicenceDecision {
  /** SPDX identifier as detected upstream, or a synthetic status label. */
  licence: string
  redistributable: boolean
  /** Why this decision was made, quoted into the import report. */
  reason: string
}

interface PolicyFile {
  schemaVersion: number
  decisions: LicenceDecision[]
  /** Statuses from LICENSES.tsv that are not a concrete licence. */
  statusPolicy: Record<string, LicenceDecision>
}

const POLICY_PATH = join(dirname(fileURLToPath(import.meta.url)), "licensing.json")

let cached: PolicyFile | undefined

export function loadLicencePolicy(): PolicyFile {
  if (cached) return cached
  cached = JSON.parse(readFileSync(POLICY_PATH, "utf-8")) as PolicyFile
  return cached
}

export type LicenceStatus = "found" | "no-license-file" | "repository-error" | "local"

export interface LicenceEvidence {
  status: LicenceStatus | "unknown"
  detected: string
  /** Path to the upstream licence text, relative to the upstream library root. */
  evidenceFile?: string
  decision: LicenceDecision
}

/**
 * Resolve a repository's licence evidence into an include/exclude decision.
 *
 * `local` is used for the two RedCat-authored skills, which are covered by the
 * upstream root MIT licence (upstream NOTICE.md).
 */
export function decideLicence(row: {
  status: string
  detected: string
  localFile?: string
}): LicenceEvidence {
  const policy = loadLicencePolicy()
  const status = normaliseStatus(row.status)
  if (status === "found") {
    const detected = row.detected.trim()
    const decision = policy.decisions.find((d) => d.licence.toLowerCase() === detected.toLowerCase())
    if (decision) {
      return { status, detected, evidenceFile: row.localFile, decision }
    }
    return {
      status,
      detected,
      evidenceFile: row.localFile,
      decision: {
        licence: detected || "UNKNOWN",
        redistributable: false,
        reason:
          "Licence was detected upstream but has no reviewed redistribution decision in this policy. " +
          "Excluded until a reviewer adds an explicit decision.",
      },
    }
  }
  const fallback = policy.statusPolicy[status] ?? policy.statusPolicy["unknown"]
  return { status, detected: row.detected.trim(), evidenceFile: row.localFile, decision: fallback }
}

function normaliseStatus(status: string): LicenceStatus | "unknown" {
  if (status === "found") return "found"
  if (status === "no-license-file") return "no-license-file"
  if (status === "local") return "local"
  if (status.startsWith("repository-error")) return "repository-error"
  return "unknown"
}
