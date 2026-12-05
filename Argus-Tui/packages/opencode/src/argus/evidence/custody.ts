import { readFile, readdir } from "fs/promises"
import { existsSync } from "fs"
import { userInfo } from "os"
import { join } from "path"
import type { ArtifactEntry, ChainOfCustodyContext, EvidenceManifest } from "./types"
import { computePackageHash, HASH_ALGORITHM_HMAC, HASH_ALGORITHM_PLAIN } from "./hash"
import { resolveSigningKey, type SigningKeyInput } from "./signing"

/**
 * Chain-of-custody population.
 *
 * `EvidenceManifest` declares who collected a package (`operator`), with what
 * (`source_tool`), in which assessment phase (`phase`), against which endpoint
 * (`target_url`), for which finding (`parent_finding_id`), and what came before
 * it (`previous_package_hash`). Declaring the fields was not enough: nothing
 * set them, so every manifest on disk recorded only *what* was collected. This
 * module is the single writer for them, and `buildManifest()` is now the one
 * place a package hash is computed — over the provenance as well, so the record
 * cannot be edited without breaking the hash.
 *
 * Provenance is taken from trusted execution context. Callers pass the
 * identity of the component that ran (a verifier's own `name`, the CLI
 * command, the collector's environment) and the finding/engagement it was run
 * for. Nothing here reads a finding's description, an LLM response, or any
 * model-authored text: a finding cannot name its own operator, tool or parent.
 *
 * ## What this does and does not provide
 *
 * A `previous_package_hash` link plus an optional HMAC proves that a package
 * was written by the key holder and that it extended a package whose hash it
 * records. It is **not** an append-only ledger: there is no independently
 * protected record of the chain tip, so packages can be deleted or truncated
 * and a chain can be re-linked by anyone holding the key. Treat it as tamper
 * evidence for individual packages, not as an immutable audit log.
 */

/**
 * Operator identity recorded on every package.
 *
 * `ARGUS_OPERATOR` labels an unattended or delegated run explicitly (a CI job
 * is not the person who authorized the engagement); otherwise the OS account
 * running Argus is the honest answer. Never throws: an identity that cannot be
 * resolved is recorded as "unknown" instead of failing collection.
 */
export function resolveOperator(explicit?: string): string {
  const named = explicit?.trim()
  if (named) return named
  const configured = process.env.ARGUS_OPERATOR?.trim()
  if (configured) return configured
  try {
    return userInfo().username || "unknown"
  } catch {
    return "unknown"
  }
}

/**
 * Resolve an endpoint against the engagement target. Returns the target when
 * there is no endpoint, the endpoint itself when it cannot be resolved, and
 * never throws — provenance is not worth losing evidence over.
 */
export function resolveTargetUrl(
  targetUrl: string | undefined,
  endpoint?: string,
): string | undefined {
  if (!targetUrl) return endpoint
  if (!endpoint) return targetUrl
  try {
    return new URL(endpoint, targetUrl).toString()
  } catch {
    return endpoint
  }
}

interface PackageLink {
  package_id: string
  created_at: string
  package_hash: string
}

/**
 * The package hash this package extends: the most recently created *other*
 * package in the same engagement.
 *
 * Ordering is a total order — `created_at` ascending, ties broken by
 * `package_id` — so two runs over the same directory pick the same predecessor
 * regardless of readdir order. It is deterministic, not authoritative: if two
 * packages share a millisecond, the lexicographically greater id is treated as
 * later even if it finished first, and nothing prevents a package from being
 * deleted after the fact.
 *
 * A rewrite of the same package (verification re-collects into the same
 * package id) is excluded so it links to the package before it rather than to
 * its own stale copy. Unreadable manifests are skipped: a broken record must
 * not break the new one.
 */
export async function previousPackageHash(
  baseDir: string,
  engagementId: string,
  packageId: string,
): Promise<string | undefined> {
  const artifactsDir = join(baseDir, engagementId, "artifacts")
  if (!existsSync(artifactsDir)) return undefined

  try {
    const entries = await readdir(artifactsDir, { withFileTypes: true })
    const links: PackageLink[] = []
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.name === packageId) continue
      const manifestPath = join(artifactsDir, entry.name, "manifest.json")
      if (!existsSync(manifestPath)) continue
      try {
        const manifest = JSON.parse(await readFile(manifestPath, "utf-8")) as Partial<EvidenceManifest>
        if (typeof manifest.package_hash !== "string" || manifest.package_hash.length === 0) continue
        links.push({
          package_id: manifest.package_id ?? entry.name,
          created_at: manifest.created_at ?? "",
          package_hash: manifest.package_hash,
        })
      } catch {
        // Corrupt manifest in a sibling package: ignore it, keep collecting.
      }
    }
    if (links.length === 0) return undefined
    links.sort((a, b) =>
      a.created_at === b.created_at
        ? a.package_id.localeCompare(b.package_id)
        : a.created_at.localeCompare(b.created_at),
    )
    return links[links.length - 1]!.package_hash
  } catch {
    return undefined
  }
}

export interface ManifestBuildOptions {
  /**
   * Key used to authenticate the package hash.
   *
   * Omitted (the normal path) means "use the configured key", i.e.
   * `ARGUS_EVIDENCE_HMAC_KEY` via `resolveSigningKey()`. An explicit `null`
   * forces an unsigned package even when a key is configured, which tests and
   * imports of historical evidence need.
   *
   * A configured key that is unusable throws: writing an unsigned package in a
   * key-configured environment would be a silent downgrade.
   */
  signingKey?: SigningKeyInput | null
}

/**
 * Build a manifest with its chain-of-custody fields populated, then hash it.
 *
 * The hash is computed last on purpose: `verifyPackage()` recomputes it from
 * the stored manifest, so any provenance written after hashing would mark the
 * package as tampered. `hash_algorithm` and `signing_key_id` are written before
 * hashing for the same reason — they are part of what the hash covers, so a
 * signed package cannot be relabelled as unsigned to skip authentication.
 *
 * Authentication is not optional-by-accident: when a signing key is resolved
 * the digest is an HMAC over the same bytes, and the manifest says so.
 */
export async function buildManifest(
  baseDir: string,
  engagementId: string,
  packageId: string,
  artifacts: ArtifactEntry[],
  custody: ChainOfCustodyContext = {},
  options: ManifestBuildOptions = {},
): Promise<EvidenceManifest> {
  const previous = await previousPackageHash(baseDir, engagementId, packageId)
  // undefined → environment, null → explicit opt-out, value → that key.
  // Throws SigningKeyError for a configured key that cannot be used.
  const signingKey = resolveSigningKey(options.signingKey)

  const manifest: EvidenceManifest = {
    package_id: packageId,
    engagement_id: engagementId,
    created_at: new Date().toISOString(),
    artifacts,
    package_hash: "",
    hash_algorithm: signingKey ? HASH_ALGORITHM_HMAC : HASH_ALGORITHM_PLAIN,
    operator: resolveOperator(custody.operator),
  }
  if (signingKey) manifest.signing_key_id = signingKey.keyId
  if (custody.source_tool) manifest.source_tool = custody.source_tool
  if (custody.phase) manifest.phase = custody.phase
  if (custody.target_url) manifest.target_url = custody.target_url
  if (custody.parent_finding_id) manifest.parent_finding_id = custody.parent_finding_id
  if (previous) manifest.previous_package_hash = previous

  manifest.package_hash = computePackageHash(manifest, artifacts, signingKey?.key ?? null)
  return manifest
}

/**
 * camelCase provenance for the in-memory `EvidencePackage` (shared/types.ts),
 * taken from the persisted manifest when there is one so the two records cannot
 * disagree.
 *
 * Every provenance field the manifest carries is mapped here. A field that is
 * persisted but dropped in this conversion is provenance that silently
 * disappears from reports even though the hash still covers it.
 */
export function packageProvenance(
  manifest: EvidenceManifest | null,
  custody: ChainOfCustodyContext = {},
): {
  operator: string
  sourceTool?: string
  phase?: string
  targetUrl?: string
  parentFindingId?: string
  previousPackageHash?: string
  signingKeyId?: string
} {
  return {
    operator: manifest?.operator ?? resolveOperator(custody.operator),
    sourceTool: manifest?.source_tool ?? custody.source_tool,
    phase: manifest?.phase ?? custody.phase,
    targetUrl: manifest?.target_url ?? custody.target_url,
    parentFindingId: manifest?.parent_finding_id ?? custody.parent_finding_id,
    previousPackageHash: manifest?.previous_package_hash,
    signingKeyId: manifest?.signing_key_id,
  }
}
