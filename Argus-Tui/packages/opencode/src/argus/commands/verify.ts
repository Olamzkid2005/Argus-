import { PlaywrightEngine } from "../browser/engine"
import { openManagedBrowser } from "../browser/engagement-egress"
import { BOLAVerifier } from "../browser/verifiers/bola"
import {
  ObjectAccessPlanError,
  discoveredResourceForFinding,
  objectAccessPlan,
} from "../browser/bola-plan"
import { StoredXSSVerifier } from "../browser/verifiers/xss"
import { XssPlanError, xssInjectionPointForFinding } from "../browser/verifiers/xss-plan"
import { PrivilegeEscalationVerifier } from "../browser/verifiers/priv-esc"
import { SSRFVerifier } from "../browser/verifiers/ssrf"
import { LFIVerifier } from "../browser/verifiers/lfi"
import { JWTVerifier } from "../browser/verifiers/jwt"
import { SecretsExposureVerifier } from "../browser/verifiers/secrets"
import { VerificationRunner } from "../browser/verifiers/runner"
import { browserProofFrom, type BrowserProof } from "../browser/proof"
import { verificationContractFor } from "../browser/contracts"
import { acquireSharedWorker } from "../bridge/shared-worker"
import { EngagementStore } from "../engagement/store"
import { ConfigLoader } from "../config/loader"
import type { IEngagementStore } from "../engagement/types"
import { CredentialStore } from "../engagement/credentials"
import { EvidenceCollector } from "../evidence/collector"
import { ConfidenceEngine } from "../engagement/confidence"
import { Confidence, ProofStatus } from "../shared/types"
import type { VerifierResult } from "../browser/types"
import { homedir } from "os"
import { join } from "path"
import { StoragePaths } from "../storage/paths"

export interface VerificationProofBridge {
  recordVerification(proof: BrowserProof): Promise<{
    persisted?: boolean
    verification_result_id?: string
    error?: string
  }>
}

export async function verifyCommand(
  findingId: string,
  options?: {
    targetUrl?: string
    credsPath?: string
    storeOverride?: IEngagementStore
    engineOverride?: PlaywrightEngine
    credStoreOverride?: CredentialStore
    collectorOverride?: EvidenceCollector
    confidenceOverride?: ConfidenceEngine
    runnerOverride?: VerificationRunner
    bridgeOverride?: VerificationProofBridge
  },
): Promise<string> {
  const store = options?.storeOverride ?? new EngagementStore()

  // Find finding by ID using direct DB lookup — replaces O(N×M) scan
  const engagementId = store.getFindingEngagementId(findingId)
  const finding = engagementId ? store.getFinding(findingId) : null

  if (!finding || !engagementId) {
    return `Finding not found: ${findingId}`
  }

  const eng = store.getEngagement(engagementId)
  const engagementTarget = eng?.target ?? "unknown"

  // Load credentials
  const credStore = options?.credStoreOverride ?? new CredentialStore()
  const creds = options?.credsPath ? credStore.load(options.credsPath) : credStore.load()
  const allRoles = credStore.getAllCredentials()
  credStore.clear()

  const targetUrl = options?.targetUrl ?? engagementTarget
  // The browser run is authorized by the engagement's resolved scope (the
  // operator's allowlist, not a caller- or model-supplied list). The confined
  // session is bound to those same entries, so the proxy and the engine cannot
  // disagree. When strict egress is requested and no boundary can be
  // established, openManagedBrowser throws rather than running unconfined.
  if (!engagementId) return `Finding ${findingId} has no engagement`
  const managed = options?.engineOverride
    ? null
    : await openManagedBrowser({
        engagementId,
        target: targetUrl,
        targetSource: options?.targetUrl ? "override" : "engagement",
      })
  const engine = options?.engineOverride ?? managed!.engine
  try {
  const evidenceBaseDir = StoragePaths.engagementsDir
  // The collector reads the operator's validated evidence settings, so
  // capture_har / capture_threshold / retention apply to verification too.
  const evidenceCollector = options?.collectorOverride ?? new EvidenceCollector(evidenceBaseDir, ConfigLoader.loadEvidenceConfig())
  // Production packages must be recorded in evidence_packages, not only on disk.
  if (typeof evidenceCollector.setEvidenceStore === "function") {
    evidenceCollector.setEvidenceStore(store)
  }
  // An encrypted engagement's verification evidence must also be encrypted at
  // rest. The collector's encryption context is per-engagement, so wire it from
  // the engagement's storage version before any artifact is written.
  if (eng && eng.storageVersion >= 3 && typeof evidenceCollector.setEncryption === "function") {
    evidenceCollector.setEncryption(engagementId)
  }
  const confidenceEngine = options?.confidenceOverride ?? new ConfidenceEngine()
  const runner = options?.runnerOverride ?? new VerificationRunner()

  const lines: string[] = []
  lines.push(`[Argus] Re-running verification for finding: ${finding.id}`)
  lines.push(`[Argus] Tool: ${finding.tool}, Target: ${targetUrl}`)

  // W1.3: a browser proof is only authoritative once the Python ledger stores
  // it. Production /verify uses the shared worker; tests may inject a bridge.
  // Injecting only an engine never bypasses the ledger requirement: without a
  // bridge the reproduced proof is downgraded (tests that assert persisted
  // proof must supply bridgeOverride).
  let proofBridge = options?.bridgeOverride
  if (!proofBridge && !options?.engineOverride) {
    proofBridge = await acquireSharedWorker().catch(() => undefined)
  }
  let proofDowngraded = false
  const downgradeProof = (result: VerifierResult): void => {
    result.proofStatus = ProofStatus.INCONCLUSIVE
    result.passed = false
    proofDowngraded = true
  }
  const persistProof = async (
    findingType: string | undefined,
    verifierName: string,
    result: VerifierResult,
  ): Promise<void> => {
    if (!proofBridge) {
      if (result.proofStatus === ProofStatus.REPRODUCED) {
        downgradeProof(result)
        lines.push(
          "[Argus] Browser proof not persisted: MCP bridge unavailable; the reproduced claim is not verified in the Python ledger",
        )
      }
      return
    }
    const contract = verificationContractFor(findingType, "typescript")
    const proof = browserProofFrom({
      engagementId,
      findingId: finding.id,
      findingType,
      target: finding.url ?? targetUrl,
      verifier: verifierName,
      result,
      contract,
    })
    try {
      const persisted = await proofBridge.recordVerification(proof)
      const id = typeof persisted?.verification_result_id === "string"
        ? persisted.verification_result_id.trim()
        : ""
      if (persisted?.persisted === true && id) {
        lines.push(`[Argus] Verification proof persisted: ${id}`)
        return
      }
      const error = typeof persisted?.error === "string" && persisted.error.trim()
        ? persisted.error.trim()
        : "Python verification ledger refused the browser proof"
      if (result.proofStatus === ProofStatus.REPRODUCED) downgradeProof(result)
      lines.push(`[Argus] Browser proof not persisted: ${error}`)
    } catch (error) {
      if (result.proofStatus === ProofStatus.REPRODUCED) downgradeProof(result)
      lines.push(`[Argus] Browser proof not persisted: ${(error as Error).message}`)
    }
  }

  // NOTE: Verifiers are purpose-built for four role archetypes:
  // attacker, victim, user, admin. Custom role names that don't
  // match one of these (even via substring) will silently skip
  // verification. Add new verifiers in browser/verifiers/ for
  // custom role archetypes.
  // Match roles flexibly: try exact match first, then case-insensitive, then substring
  // This ensures verifiers work with arbitrary role names (e.g. "Attacker", "victim1",
  // "regular-user", "admin_role") rather than only exact lowercase "attacker"/"victim".
  const matchRole = (name: string): { username: string; password: string } | undefined => {
    // 1. Exact case-insensitive match
    const exactMatch = Object.entries(allRoles).find(
      ([key]) => key.toLowerCase() === name.toLowerCase(),
    )
    if (exactMatch) return exactMatch[1] as { username: string; password: string }
    // 2. Substring match (e.g. "attacker1" matches "attacker")
    const substringMatch = Object.entries(allRoles).find(
      ([key]) => key.toLowerCase().includes(name.toLowerCase()),
    )
    if (substringMatch) return substringMatch[1] as { username: string; password: string }
    return undefined
  }

  const attackerRole = matchRole("attacker")
  const victimRole = matchRole("victim")
  const userRole = matchRole("user")
  const adminRole = matchRole("admin")

  // Determine which verifier to run based on finding tool
  try {
    if (finding.tool?.includes("bola") || finding.subtype === "bola" || finding.subtype === "idor") {
      // Stage 4.2: no hard-coded path and no borrowed role. The plan requires
      // the finding's discovered endpoint plus two real, distinct identities;
      // otherwise the check is reported unsupported rather than skipped.
      try {
        // Role names stay flexible ("Attacker", "victim_role", …), but the
        // plan still requires both accounts to exist and be distinct.
        const roleName = (want: string) =>
          Object.keys(allRoles).find((key) => key.toLowerCase().includes(want))
        const plan = objectAccessPlan(
          allRoles,
          discoveredResourceForFinding(finding, targetUrl, {
            ownerRole: roleName("victim"),
            accessorRole: roleName("attacker"),
          }),
        )
        const verifier = new BOLAVerifier(engine, targetUrl, plan, evidenceCollector, engagementId, findingId)
        const result = await runner.run(verifier)
        await persistProof(finding.subtype ?? "bola", verifier.name, result)
        lines.push(`[BOLA] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
      } catch (error) {
        if (error instanceof ObjectAccessPlanError) {
          lines.push(`[BOLA] unsupported: ${error.message}`)
          await persistProof(finding.subtype ?? "bola", "bola", {
            passed: false,
            proofStatus: ProofStatus.UNSUPPORTED,
            confidence: Confidence.INFORMATIONAL,
            confidenceScore: 0,
            evidence: [],
            summary: `Object-access verification unsupported: ${error.message}`,
            controls: [],
            identity: [],
            error: { step: "setup", name: error.name, message: error.message },
          })
        } else {
          throw error
        }
      }
    } else if ((finding.tool?.includes("xss") || finding.subtype === "xss" || finding.subtype === "xss_stored" || finding.subtype === "xss_reflected") && (userRole || adminRole)) {
      // Stage 4.3: the victim view is the discovered endpoint/parameter (in a
      // separate victim session), never a guessed page. The verifier builds its
      // own nonce-bearing payload and confirms only an execution report from
      // the victim page.
      try {
        const plan = xssInjectionPointForFinding(finding, targetUrl)
        const verifier = new StoredXSSVerifier(engine, plan, evidenceCollector, engagementId, findingId)
        const result = await runner.run(verifier)
        await persistProof(finding.subtype ?? "xss", verifier.name, result)
        lines.push(`[XSS] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
      } catch (error) {
        if (error instanceof XssPlanError) {
          lines.push(`[XSS] unsupported: ${error.message}`)
          await persistProof(finding.subtype ?? "xss", "xss", {
            passed: false,
            proofStatus: ProofStatus.UNSUPPORTED,
            confidence: Confidence.INFORMATIONAL,
            confidenceScore: 0,
            evidence: [],
            summary: `XSS verification unsupported: ${error.message}`,
            controls: [],
            identity: [],
            error: { step: "setup", name: error.name, message: error.message },
          })
        } else {
          throw error
        }
      }
    } else if ((finding.tool?.includes("priv-esc") || finding.subtype === "privilege_escalation" || finding.subtype === "privesc") && userRole) {
      const verifier = new PrivilegeEscalationVerifier(engine, targetUrl, ["/admin"], userRole, evidenceCollector, engagementId, findingId)
      const result = await runner.run(verifier)
      await persistProof(finding.subtype ?? "privesc", verifier.name, result)
      lines.push(`[PrivEsc] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
    } else if ((finding.tool?.includes("ssrf") || finding.subtype === "ssrf") && targetUrl) {
      const ssrfEndpoint = finding.description?.match(/\/\S+/)?.[0] ?? "/"
      const verifier = new SSRFVerifier(engine, targetUrl, ssrfEndpoint, evidenceCollector, engagementId, findingId)
      const result = await runner.run(verifier)
      await persistProof(finding.subtype ?? "ssrf", verifier.name, result)
      lines.push(`[SSRF] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
    } else if ((finding.tool?.includes("lfi") || finding.tool?.includes("path_traversal") || finding.subtype === "lfi" || finding.subtype === "path_traversal") && targetUrl) {
      const lfiParam = finding.description?.match(/(?:file|page|include|path|template|load|read|document|folder|root|preview|view|dir|show|url|lang|cat)\s*[:=]\s*\S+/i)?.[0] ?? finding.description?.match(/(\/[^\s,]+)/)?.[1] ?? "file"
      const verifier = new LFIVerifier(engine, targetUrl, lfiParam.startsWith("/") ? lfiParam : `?${lfiParam}=`, evidenceCollector, engagementId, findingId)
      const result = await runner.run(verifier)
      await persistProof(finding.subtype ?? "lfi", verifier.name, result)
      lines.push(`[LFI] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
    } else if ((finding.tool?.includes("jwt") || finding.subtype === "jwt" || finding.subtype === "jwt_tampering" || finding.subtype === "jwt_none_algorithm") && targetUrl) {
      const protectedEndpoint = finding.description?.match(/(\/[^\s,]+)/)?.[1] ?? "/admin"
      const jwtMatch = finding.description?.match(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/)
      const verifier = new JWTVerifier(engine, targetUrl, protectedEndpoint, jwtMatch?.[0], evidenceCollector, engagementId, findingId)
      const result = await runner.run(verifier)
      await persistProof(finding.subtype ?? "jwt", verifier.name, result)
      lines.push(`[JWT] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
    } else if ((finding.tool?.includes("secrets") || finding.subtype === "secrets" || finding.subtype === "exposed_secrets" || finding.subtype === "exposed_credentials") && targetUrl) {
      const scanEndpoint = finding.description?.match(/(\/[^\s,]+)/)?.[1] ?? "/"
      const verifier = new SecretsExposureVerifier(engine, targetUrl, scanEndpoint, evidenceCollector, engagementId, findingId)
      const result = await runner.run(verifier)
      await persistProof(finding.subtype ?? "secrets", verifier.name, result)
      lines.push(`[Secrets] ${result.summary} (proof: ${result.proofStatus}, confidence: ${result.confidence})`)
    } else {
      lines.push(`[Argus] No matching verifier found for tool: ${finding.tool}`)
      lines.push(`[Argus] Available roles: ${Object.keys(allRoles).join(", ") || "none"}`)
    }
  } catch (error) {
    lines.push(`[Argus] Verification failed: ${(error as Error).message}`)
  }

  if (proofDowngraded) {
    // A proof the authoritative Python ledger refused is not a verification:
    // mirror WorkflowRunner by downgrading the printed claim and auditing it.
    lines.push(
      "[Argus] Status downgraded to INCONCLUSIVE: browser proof was not persisted to the Python verification ledger",
    )
    try {
      store.appendAuditLog(
        engagementId,
        "verification",
        `Finding ${findingId} browser proof not persisted; reproduced claim downgraded to inconclusive`,
        { findingId, verifier: finding.tool },
      )
    } catch {
      // Audit logging is best-effort and must not hide the downgrade line.
    }
  }

  // Capture evidence only when the finding meets the configured threshold.
  // The direct verify path does not rerun the verifier result here, so the
  // persisted finding confidence is the gate; below-threshold evidence is not
  // written merely because a screenshot was convenient to take.
  if (typeof evidenceCollector.shouldCapture === "function" && !evidenceCollector.shouldCapture(finding.confidence)) {
    lines.push(
      `[Argus] Evidence not captured for ${findingId}: confidence ${Confidence[finding.confidence] ?? finding.confidence} is below the configured evidence.capture_threshold`,
    )
  } else {
    try {
      const ctx = await engine.createContext()
      const page = await ctx.newPage()
      await page.goto(targetUrl, { waitUntil: "networkidle", timeout: 30000 })
      const shot = await engine.captureScreenshot(page)
      const screenshotArtifact = await evidenceCollector.captureScreenshot(engagementId, findingId, shot)
      const manifest = await evidenceCollector.createPackage(
        engagementId,
        findingId,
        screenshotArtifact ? [screenshotArtifact] : [],
        {
          source_tool: "argus-verify",
          phase: "verify",
          target_url: targetUrl,
          parent_finding_id: findingId,
        },
      )
      // Collectors without a store hook (for example test doubles) are
      // recorded here so every verify path produces the database row.
      if (typeof evidenceCollector.setEvidenceStore !== "function" && manifest?.package_id && manifest?.package_hash) {
        store.saveEvidencePackage(manifest.package_id, findingId, manifest.package_hash)
      }
      await page.close()
      await ctx.close()
      lines.push(`[Argus] Evidence captured for ${findingId}`)
    } catch { console.warn("[verify] evidence screenshot failed") }
  }

  await engine.close()
  return lines.join("\n")
  } finally {
    // Idempotent, and reached on success, a thrown verifier, a timeout and a
    // cancellation: no supervisor outlives the run.
    if (managed) await managed.stop()
  }
}
