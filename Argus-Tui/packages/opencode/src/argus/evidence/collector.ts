import { mkdir, writeFile, readdir, stat, unlink, rmdir, chmod } from "fs/promises"
import { join, extname } from "path"
import { existsSync, readFileSync } from "fs"
import { createHash, randomBytes } from "crypto"
import type { ChainOfCustodyContext, EvidenceManifest, ArtifactEntry } from "./types"
import type { ManifestBuildOptions } from "./custody"
import { ArtifactStore } from "./store"
import { Confidence } from "../shared/types"
import { EncryptedFileHandle } from "../storage/encrypted-file"
import { EncryptionManager } from "../storage/encryption"
import { parseHarDirectory, formatRequest, formatResponse } from "./har-parser"

interface CollectorConfig {
  retention_days: number
  max_engagement_size_mb: number
  capture_har: boolean
  capture_video: boolean
  capture_threshold: Confidence
}

const DEFAULT_CONFIG: CollectorConfig = {
  retention_days: 30,
  max_engagement_size_mb: 500,
  capture_har: false,
  capture_video: false,
  capture_threshold: Confidence.HIGH,
}

export interface EvidencePackageRecorder {
  saveEvidencePackage(id: string, findingId: string, packageHash: string): void
}

export class EvidenceCollector {
  private config: CollectorConfig
  /** When set, binary evidence files are encrypted at rest using this engagement's derived key. */
  private encryptionEngagementId: string | null = null
  /** When set, package metadata is recorded in the engagement database. */
  private evidenceStore: EvidencePackageRecorder | null = null

  constructor(
    private baseDir: string,
    config?: Partial<CollectorConfig>,
    encryptionEngagementId?: string,
  ) {
    this.config = { ...DEFAULT_CONFIG, ...config }
    this.encryptionEngagementId = encryptionEngagementId ?? null
  }

  /**
   * Enable or disable encryption for this collector.
   * When set, binary files (screenshots, request/response text) are encrypted
   * at rest using AES-256-GCM with per-file derived keys.
   * Requires the master key to be loaded via EncryptionManager.getMasterKey().
   */
  setEncryption(engagementId: string): void {
    this.encryptionEngagementId = engagementId
  }

  /**
   * Record every package written by this collector in the engagement store.
   * Production callers set this so evidence_packages is not left empty.
   */
  setEvidenceStore(store: EvidencePackageRecorder | null): void {
    this.evidenceStore = store
  }

  /**
   * Check whether this write must be encrypted.
   *
   * Fail closed: when encryption was requested, a missing master key is an
   * error. Returning to plaintext would silently defeat the operator's
   * explicit protection request.
   */
  private _isEncrypted(): boolean {
    if (this.encryptionEngagementId === null) return false
    if (EncryptionManager.getCachedMasterKey() === null) {
      throw new Error(
        `Encryption requested for engagement ${this.encryptionEngagementId} but master key is not cached. ` +
          "Set ARGUS_KEY_PASSPHRASE or call EncryptionManager.loadKey() before collecting evidence."
      )
    }
    return true
  }

  /**
   * Get the master key for encryption. Returns null if not available.
   */
  private _getMasterKey(): Buffer | null {
    return EncryptionManager.getCachedMasterKey()
  }

  private async ensureDir(path: string): Promise<void> {
    await mkdir(path, { recursive: true, mode: 0o700 })
    await chmod(path, 0o700)
  }

  private validateId(id: string, label: string): void {
    if (!/^[\w-]+$/.test(id)) throw new Error(`Invalid ${label}: ${id}`)
  }

  /**
   * Check the engagement storage limit before writing.
   * Returns true if within limit; false if over (caller should skip or compress).
   */
  async checkStorageLimit(engagementId: string): Promise<boolean> {
    this.validateId(engagementId, "engagementId")
    const engDir = join(this.baseDir, engagementId)
    if (!existsSync(engDir)) return true

    let totalBytes = 0
    try {
      // recursive + withFileTypes requires Node 18.17+. Bun supports it natively.
      // Argus runs under Bun, so this is not a compatibility concern in practice.
      const entries = await readdir(engDir, { recursive: true, withFileTypes: true })
      for (const entry of entries) {
        if (entry.isFile()) {
          const filePath = join(entry.parentPath, entry.name)
          totalBytes += (await stat(filePath)).size
        }
      }
    } catch (e) {
      console.warn(`[Evidence] Failed to check storage limit for ${engagementId}: ${(e as Error).message}`)
      return false
    }

    const maxBytes = this.config.max_engagement_size_mb * 1024 * 1024
    const warnThreshold = maxBytes * 0.8
    const isOver = totalBytes >= maxBytes

    if (isOver) {
      console.warn(`[Evidence] Engagement ${engagementId} exceeds storage limit (${(totalBytes / 1024 / 1024).toFixed(1)}MB / ${this.config.max_engagement_size_mb}MB)`)
    } else if (totalBytes >= warnThreshold) {
      console.warn(`[Evidence] Engagement ${engagementId} at ${((totalBytes / maxBytes) * 100).toFixed(0)}% of storage limit`)
    }

    return !isOver
  }

  /**
   * Prune old or oversized artifacts: compress PNG screenshots when near limit,
   * delete files older than retention_days for completed engagements.
   */
  async pruneEngagement(engagementId: string, retentionDays?: number): Promise<number> {
    this.validateId(engagementId, "engagementId")
    const engDir = join(this.baseDir, engagementId, "artifacts")
    if (!existsSync(engDir)) return 0

    const days = retentionDays ?? this.config.retention_days
    // Zero days of retention means "keep nothing". Comparing against
    // `Date.now()` for that case made the result depend on filesystem clock
    // granularity — a file written microseconds earlier can carry an mtime
    // ahead of the process clock, so a 0-day prune deleted nothing on the CI
    // runner. An infinite cutoff states the intent instead.
    const cutoff = days <= 0 ? Number.POSITIVE_INFINITY : Date.now() - days * 86400000
    let pruned = 0

    try {
      const findingDirs = await readdir(engDir, { withFileTypes: true })
      for (const findingDir of findingDirs) {
        if (!findingDir.isDirectory()) continue
        const findingPath = join(engDir, findingDir.name)

        // Walk each artifact type directory (screenshots/, requests/, responses/)
        const typeDirs = await readdir(findingPath, { withFileTypes: true })
        for (const typeDir of typeDirs) {
          if (!typeDir.isDirectory()) continue
          const typePath = join(findingPath, typeDir.name)
          const files = await readdir(typePath, { withFileTypes: true })

          for (const file of files) {
            if (!file.isFile()) continue
            const filePath = join(typePath, file.name)

            try {
              const fileStat = await stat(filePath)
              if (fileStat.mtimeMs <= cutoff) {
                await unlink(filePath)
                pruned++
              }
            } catch (e) {
              console.warn(`[Evidence] Failed to stat/unlink ${filePath}: ${(e as Error).message}`)
            }
          }
        }

        // Clean up empty directories
        for (const typeDir of typeDirs) {
          if (!typeDir.isDirectory()) continue
          const typePath = join(findingPath, typeDir.name)
          try {
            const remaining = await readdir(typePath)
            if (remaining.length === 0) {
              await rmdir(typePath)
            }
          } catch (e) {
            console.warn(`[Evidence] Failed to remove empty dir ${typePath}: ${(e as Error).message}`)
          }
        }
      }
    } catch (e) {
      console.warn(`[Evidence] pruneEngagement error: ${(e as Error).message}`)
      return pruned
    }

    return pruned
  }

  async saveRequest(engagementId: string, findingId: string, request: string): Promise<ArtifactEntry> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    const encrypted = this._isEncrypted()
    const dir = join(this.baseDir, engagementId, "artifacts", findingId, "requests")
    await this.ensureDir(dir)
    const fileName = `request-${Date.now()}-${randomBytes(4).toString("hex")}.txt`
    const filePath = join(dir, fileName)
    const plaintext = Buffer.from(request, "utf-8")
    const relativePath = join("requests", fileName)

    if (encrypted) {
      const masterKey = this._getMasterKey()!
      const fileId = EncryptedFileHandle.fileIdFromPath(relativePath)
      EncryptedFileHandle.writeEncrypted(filePath, plaintext, masterKey, this.encryptionEngagementId!, fileId)
    } else {
      await writeFile(filePath, plaintext, { mode: 0o600 })
    }

    return {
      path: relativePath,
      hash: createHash("sha256").update(plaintext).digest("hex"),
      type: "request" as const,
      size_bytes: plaintext.length,
    }
  }

  async saveResponse(engagementId: string, findingId: string, response: string): Promise<ArtifactEntry> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    const encrypted = this._isEncrypted()
    const dir = join(this.baseDir, engagementId, "artifacts", findingId, "responses")
    await this.ensureDir(dir)
    const fileName = `response-${Date.now()}-${randomBytes(4).toString("hex")}.txt`
    const filePath = join(dir, fileName)
    const plaintext = Buffer.from(response, "utf-8")
    const relativePath = join("responses", fileName)

    if (encrypted) {
      const masterKey = this._getMasterKey()!
      const fileId = EncryptedFileHandle.fileIdFromPath(relativePath)
      EncryptedFileHandle.writeEncrypted(filePath, plaintext, masterKey, this.encryptionEngagementId!, fileId)
    } else {
      await writeFile(filePath, plaintext, { mode: 0o600 })
    }

    return {
      path: relativePath,
      hash: createHash("sha256").update(plaintext).digest("hex"),
      type: "response" as const,
      size_bytes: plaintext.length,
    }
  }

  /**
   * Save a textual log artifact (execution events, cleanup outcome, verifier
   * diagnostics) next to the request/response evidence.
   *
   * Stage 4.3 item 3: an XSS confirmation has to keep the execution event and
   * the cleanup outcome, not just a screenshot, so they are persisted as
   * first-class `log` artifacts alongside the HTTP evidence.
   */
  async saveLog(engagementId: string, findingId: string, log: string): Promise<ArtifactEntry> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    const encrypted = this._isEncrypted()
    const dir = join(this.baseDir, engagementId, "artifacts", findingId, "logs")
    await this.ensureDir(dir)
    const fileName = `log-${Date.now()}-${randomBytes(4).toString("hex")}.txt`
    const filePath = join(dir, fileName)
    const plaintext = Buffer.from(log, "utf-8")
    const relativePath = join("logs", fileName)

    if (encrypted) {
      const masterKey = this._getMasterKey()!
      const fileId = EncryptedFileHandle.fileIdFromPath(relativePath)
      EncryptedFileHandle.writeEncrypted(filePath, plaintext, masterKey, this.encryptionEngagementId!, fileId)
    } else {
      await writeFile(filePath, plaintext, { mode: 0o600 })
    }

    return {
      path: relativePath,
      hash: createHash("sha256").update(plaintext).digest("hex"),
      type: "log" as const,
      size_bytes: plaintext.length,
    }
  }

  /**
   * Whether an artifact at `confidence` should be captured.
   *
   * evidence.capture_threshold is the minimum confidence worth storing: a
   * LOW-threshold engagement keeps everything, a CONFIRMED one keeps only
   * confirmed findings. Callers that know a finding's confidence gate on this
   * so the setting changes real capture behavior.
   */
  shouldCapture(confidence: Confidence): boolean {
    return confidence >= this.config.capture_threshold
  }

  /** Whether browser video capture is enabled (evidence.capture_video). */
  get capturesVideo(): boolean {
    return this.config.capture_video
  }

  /** Whether HAR recording/ingestion is enabled (evidence.capture_har). */
  get capturesHar(): boolean {
    return this.config.capture_har
  }

  /** Evidence settings callers need when configuring a browser context. */
  get captureConfig(): CollectorConfig {
    return { ...this.config }
  }

  /**
   * Persist a Playwright video file through the same storage-limit and
   * optional encryption lifecycle as other artifacts. The video is copied,
   * never moved, so the producing context/page remains owner of its temp file
   * until normal browser cleanup.
   */
  async saveVideo(engagementId: string, findingId: string, videoPath: string): Promise<ArtifactEntry> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!this.config.capture_video) throw new Error("Video capture is disabled by evidence.capture_video")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    const encrypted = this._isEncrypted()
    const plaintext = readFileSync(videoPath)
    const dir = join(this.baseDir, engagementId, "artifacts", findingId, "videos")
    await this.ensureDir(dir)
    const fileName = `video-${Date.now()}-${randomBytes(4).toString("hex")}.webm`
    const filePath = join(dir, fileName)
    const relativePath = join("videos", fileName)

    if (encrypted) {
      const masterKey = this._getMasterKey()!
      const fileId = EncryptedFileHandle.fileIdFromPath(relativePath)
      EncryptedFileHandle.writeEncrypted(filePath, plaintext, masterKey, this.encryptionEngagementId!, fileId)
    } else {
      await writeFile(filePath, plaintext, { mode: 0o600 })
    }

    return {
      path: relativePath,
      hash: createHash("sha256").update(plaintext).digest("hex"),
      type: "video" as const,
      size_bytes: plaintext.length,
    }
  }

  async captureScreenshot(engagementId: string, findingId: string, screenshotBuffer: Buffer): Promise<ArtifactEntry> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    const encrypted = this._isEncrypted()
    const dir = join(this.baseDir, engagementId, "artifacts", findingId, "screenshots")
    await this.ensureDir(dir)
    const fileName = `screenshot-${Date.now()}-${randomBytes(4).toString("hex")}.png`
    const filePath = join(dir, fileName)
    const relativePath = join("screenshots", fileName)

    if (encrypted) {
      const masterKey = this._getMasterKey()!
      const fileId = EncryptedFileHandle.fileIdFromPath(relativePath)
      EncryptedFileHandle.writeEncrypted(filePath, screenshotBuffer, masterKey, this.encryptionEngagementId!, fileId)
    } else {
      await writeFile(filePath, screenshotBuffer, { mode: 0o600 })
    }

    return {
      path: relativePath,
      hash: createHash("sha256").update(screenshotBuffer).digest("hex"),
      type: "screenshot" as const,
      size_bytes: screenshotBuffer.length,
    }
  }

  /**
   * Ingest HAR files from a directory, saving each request/response pair
   * through the EvidenceCollector and returning all created artifact entries.
   *
   * Uses the har-parser module to read and parse Playwright HAR files,
   * then saves the request and response data as text artifacts. The resulting
   * artifacts can be passed directly to createPackage().
   *
   * @param engagementId - The engagement these artifacts belong to.
   * @param findingId - The finding these artifacts are evidence for.
   * @param harDir - Directory containing .har files from Playwright's recordHar.
   * @returns Array of ArtifactEntry created (empty if no HAR files found or on error).
   */
  async ingestHarFiles(engagementId: string, findingId: string, harDir: string): Promise<ArtifactEntry[]> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")

    // evidence.capture_har: HAR ingestion is opt-in, so the documented
    // setting actually decides whether archives are stored.
    if (!this.config.capture_har) return []

    if (!existsSync(harDir)) {
      return []
    }

    if (!(await this.checkStorageLimit(engagementId))) {
      console.warn(`[Evidence] Storage limit exceeded for ${engagementId} — skipping HAR ingestion`)
      return []
    }

    const entries = parseHarDirectory(harDir)
    if (entries.length === 0) {
      return []
    }

    const artifacts: ArtifactEntry[] = []
    let saved = 0

    for (const entry of entries) {
      try {
        const reqText = formatRequest(entry)
        const resText = formatResponse(entry)

        const reqArtifact = await this.saveRequest(engagementId, findingId, reqText)
        artifacts.push(reqArtifact)

        const resArtifact = await this.saveResponse(engagementId, findingId, resText)
        artifacts.push(resArtifact)

        saved++
      } catch (e) {
        console.warn(`[Evidence] Failed to save HAR entry for ${entry.url}: ${(e as Error).message}`)
      }
    }

    console.log(`[Evidence] Ingested ${saved} HAR entries from ${harDir} for finding ${findingId}`)
    return artifacts
  }

  async createPackage(
    engagementId: string,
    findingId: string,
    artifacts: ArtifactEntry[],
    custody: ChainOfCustodyContext = {},
    options: ManifestBuildOptions = {},
  ): Promise<EvidenceManifest> {
    this.validateId(engagementId, "engagementId")
    this.validateId(findingId, "findingId")
    if (!(await this.checkStorageLimit(engagementId))) throw new Error(`Storage limit exceeded for engagement ${engagementId}`)
    // Single package writer: ArtifactStore builds the manifest, custody chain
    // link and 0600 manifest on disk so collector and store cannot drift.
    const store = new ArtifactStore(this.baseDir)
    const manifest = await store.createPackage(engagementId, findingId, artifacts, custody, options)
    if (this.evidenceStore) {
      this.evidenceStore.saveEvidencePackage(manifest.package_id, findingId, manifest.package_hash)
    }
    return manifest
  }
}
