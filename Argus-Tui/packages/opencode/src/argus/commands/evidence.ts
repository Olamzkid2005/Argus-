import { existsSync, readFileSync } from "fs"
import { join } from "path"
import { EngagementStore } from "../engagement/store"
import type { IEngagementStore } from "../engagement/types"
import { EvidenceCollector } from "../evidence/collector"
import { verifyPackage } from "../evidence/integrity"
import { StoragePaths } from "../storage/paths"
import { EncryptionManager } from "../storage/encryption"
import { ConfigLoader } from "../config/loader"
import type { IntegrityReport } from "../evidence/types"

/**
 * Human-readable split of the two questions a package verification answers.
 *
 * "Intact" is about the bytes; "authenticated" is about who wrote them. A
 * historical SHA-256 package can be perfectly intact without proving its
 * author, so it must never be labelled tampered for that reason alone.
 */
function integrityLabel(report: IntegrityReport): string {
  switch (report.integrity) {
    case "verified":
      return "verified"
    case "failed":
      return "failed (contents do not match the manifest)"
    case "unknown":
      return report.authenticity === "unavailable"
        ? "unknown (cannot be checked without the signing key)"
        : "unknown"
  }
}

function authenticityLabel(report: IntegrityReport): string {
  const key = report.keyId ? `, key id ${report.keyId}` : ""
  switch (report.authenticity) {
    case "verified":
      // When the bytes no longer match, the MAC still proves only that the
      // *manifest* is genuine — never that the package is trustworthy.
      if (report.integrity === "failed") {
        return `verified for the manifest only (hmac-sha256${key}) — artifact bytes were modified`
      }
      return `verified (hmac-sha256${key})`
    case "unproven":
      return "unproven (no HMAC — contents only)"
    case "unavailable":
      return `unavailable (signed with hmac-sha256${key}, no key configured)`
    case "failed":
      return `failed (HMAC does not match any configured key${key})`
    case "unknown":
      return "unknown"
  }
}

/**
 * Explicit trust statement. A verified MAC over a manifest whose artifacts no
 * longer match must never be read as "the package is fine".
 */
function trustLabel(report: IntegrityReport): string | null {
  if (report.integrity !== "failed") return null
  return "Trust: NOT TRUSTWORTHY — evidence contents changed after the manifest was sealed"
}

/** One-line verdict that never conflates intact-but-unauthenticated with tampered. */
function verificationStatus(report: IntegrityReport): string {
  if (report.integrity === "failed") return "TAMPERED"
  if (report.integrity === "verified") {
    return report.authenticity === "verified" ? "INTACT (AUTHENTICATED)" : "INTACT (UNAUTHENTICATED)"
  }
  if (report.authenticity === "unavailable") return "UNVERIFIABLE (SIGNING KEY UNAVAILABLE)"
  if (report.authenticity === "failed") return "AUTHENTICATION FAILED"
  return "UNVERIFIABLE"
}

export async function evidenceCommand(
  action: "list" | "show" | "prune" | "verify-package",
  args: string[],
  overrides?: {
    store?: IEngagementStore
    collector?: EvidenceCollector
    evidenceBaseDir?: string
  },
): Promise<string> {
  const store = overrides?.store ?? new EngagementStore()
  const evidenceBaseDir = overrides?.evidenceBaseDir ?? StoragePaths.engagementsDir
  const lines: string[] = []

  switch (action) {
    case "list": {
      const engagementId = args[0]
      if (engagementId) {
        // List evidence for a specific engagement (bulk query instead of N+1)
        const evidenceByFinding = store.getEvidenceByEngagement(engagementId)
        if (evidenceByFinding.length === 0) {
          return `No findings for engagement ${engagementId}`
        }
        lines.push(`Evidence for engagement ${engagementId}:`)
        for (const entry of evidenceByFinding) {
          lines.push(`  ${entry.findingId}: ${entry.findingTitle} (${entry.packages.length} package(s))`)
          for (const pkg of entry.packages) {
            for (const art of pkg.artifacts) {
              lines.push(`    └─ ${art.type}: ${art.path} (${art.sizeBytes} bytes)`)
            }
          }
        }
      } else {
        // List all engagements with findings (single grouped query instead of N+1)
        const engagements = store.listEngagements()
        if (engagements.length === 0) {
          return "No engagements found"
        }
        const ids = engagements.map((e) => e.id)
        const countsByEngId = store.getFindingCountsByEngagementIds(ids)
        lines.push("Engagements with evidence:")
        for (const eng of engagements) {
          const count = countsByEngId.get(eng.id)?.total ?? 0
          if (count > 0) {
            lines.push(`  ${eng.id}: ${eng.target} (${count} finding(s))`)
          }
        }
      }
      break
    }

    case "show": {
      const engagementId = args[0]
      const packageId = args[1]
      if (!engagementId || !packageId) {
        return "Usage: evidence show <engagement-id> <package-id>"
      }
      // Load the key (not only the short-lived cache) so verification after
      // a restart still works.
      const masterKey = EncryptionManager.loadKeySync() ?? undefined
      const result = await verifyPackage(evidenceBaseDir, engagementId, packageId, { masterKey })
      lines.push(`Package ID: ${result.packageId}`)
      lines.push(`Valid: ${result.valid}`)
      lines.push(`Hash: ${result.hashAlgorithm}`)
      lines.push(`Integrity: ${integrityLabel(result)}`)
      lines.push(`Authenticity: ${authenticityLabel(result)}`)
      const trust = trustLabel(result)
      if (trust) lines.push(trust)
      const manifestPath = join(evidenceBaseDir, engagementId, "artifacts", packageId, "manifest.json")
      if (existsSync(manifestPath)) {
        const manifest = JSON.parse(readFileSync(manifestPath, "utf-8"))
        if (manifest.artifacts?.length > 0) {
          lines.push("Artifacts:")
          for (const art of manifest.artifacts) {
            lines.push(`  - ${art.path} (${art.type}, ${art.size_bytes} bytes)`)
          }
        }
      }
      if (result.errors.length > 0) {
        for (const err of result.errors) {
          lines.push(`  Error: ${err}`)
        }
      }
      if (result.warnings.length > 0) {
        for (const warning of result.warnings) {
          lines.push(`  Warning: ${warning}`)
        }
      }
      lines.push(`Status: ${verificationStatus(result)}`)
      break
    }

    case "prune": {
      const rawDays = args[0] ?? "30"
      const retentionDays = parseInt(rawDays, 10)
      if (isNaN(retentionDays) || retentionDays < 1) {
        return `Invalid retention days: "${rawDays}". Usage: evidence prune [days] (must be a positive integer, defaults to 30)`
      }
      const engagements = store.listEngagements()
      let totalPruned = 0
      // An explicit day argument still wins; otherwise the collector falls
      // back to the configured evidence.retention_days.
      const configured = ConfigLoader.loadEvidenceConfig()
      const effectiveDays = args[0] ? retentionDays : configured.retention_days
      for (const eng of engagements) {
        const collector = overrides?.collector ?? new EvidenceCollector(evidenceBaseDir, configured)
        const pruned = await collector.pruneEngagement(eng.id, args[0] ? retentionDays : undefined)
        totalPruned += pruned
        store.appendAuditLog(eng.id, "EVIDENCE_PRUNE", `Pruned ${pruned} artifact(s) older than ${effectiveDays} days`)
      }
      lines.push(`Pruned ${totalPruned} artifact(s) older than ${effectiveDays} days across ${engagements.length} engagement(s)`)
      break
    }

    case "verify-package": {
      const engagementId = args[0]
      const packageId = args[1]
      if (!engagementId || !packageId) {
        return "Usage: evidence verify-package <engagement-id> <package-id>"
      }
      // Load the key (not only the short-lived cache) so verification after
      // a restart still works.
      const masterKey = EncryptionManager.loadKeySync() ?? undefined
      const result = await verifyPackage(evidenceBaseDir, engagementId, packageId, { masterKey })
      const fingerprint = result.keyId ? `, key id ${result.keyId}` : ""
      if (result.authenticated) {
        lines.push(
          `Package ${packageId}: OK — AUTHENTICATED (${result.hashAlgorithm}${fingerprint}, ${result.manifestHash})`,
        )
      } else if (result.integrity === "failed") {
        // Contents no longer match the record: an artifact was edited or
        // replaced. Distinct from "intact but unsigned".
        lines.push(
          `Package ${packageId}: INVALID — TAMPERED (evidence package not trustworthy: contents changed after sealing)`,
        )
      } else if (result.integrity === "verified") {
        // Intact but unproven: an unsigned package in an environment without a
        // key, or a historical package in a keyed one. Never "tampered".
        lines.push(
          `Package ${packageId}: OK — INTACT, NOT AUTHENTICATED (${result.hashAlgorithm}, ${result.manifestHash})`,
        )
      } else if (result.authenticity === "unavailable") {
        lines.push(
          `Package ${packageId}: UNVERIFIABLE — signed package (hmac-sha256${fingerprint}) needs its signing key`,
        )
      } else if (result.authenticity === "failed") {
        lines.push(`Package ${packageId}: INVALID — AUTHENTICATION FAILED`)
      } else {
        lines.push(`Package ${packageId}: INVALID`)
      }
      for (const err of result.errors) {
        lines.push(`  ${err}`)
      }
      for (const warning of result.warnings) {
        lines.push(`  Warning: ${warning}`)
      }
      break
    }

    default:
      return `Unknown evidence action: ${action}. Use: list, show <package-id>, prune [keep-last], verify-package <package-id>`
  }

  return lines.join("\n")
}
