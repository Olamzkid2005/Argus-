/**
 * TypeScript half of the Gate-1 spine canary.
 *
 * It runs the real writers against the canary's temporary ARGUS_DATA_DIR:
 *   - EvidenceCollector + ArtifactStore.createPackage -> verifyPackage (M3)
 *   - EngagementStore.saveEvidencePackage (M4)
 *   - EngagementStore.recordToolExecution (M5)
 *   - resumeCommand on a failed phase with a duplicate COMPLETED ledger row (M8)
 *
 * The Python canary starts this script with an isolated environment and reads
 * the JSON result file named by CANARY_RESULT_PATH.
 */
import { existsSync, mkdirSync, writeFileSync } from "fs"
import { join } from "path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { EvidenceCollector } from "../../../src/argus/evidence/collector"
import { ArtifactStore } from "../../../src/argus/evidence/store"
import { verifyPackage } from "../../../src/argus/evidence/integrity"
import { StoragePaths } from "../../../src/argus/storage/paths"
import { buildCheckpoint } from "../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../src/argus/browser/scope-guard"
import { resumeCommand } from "../../../src/argus/commands/resume"
import { forceTaskStatus } from "../../../src/argus/orchestration/runtime"
import type { AssessmentPlan } from "../../../src/argus/planner/types"
import type { PhaseRecord } from "../../../src/argus/engagement/types"

const targetUrl = process.env.CANARY_TARGET_URL || "http://127.0.0.1:1/"
const resultPath = process.env.CANARY_RESULT_PATH || ""
const dataDir = process.env.ARGUS_DATA_DIR || ""

const result: Record<string, any> = {
  dataDir,
  targetUrl,
  rootDbPath: StoragePaths.db,
}

function phaseRequest(id: string, name: string, target: string) {
  return {
    phaseId: id,
    name,
    workflowName: "full_assessment",
    target,
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: false,
  }
}

function plan(phases: ReturnType<typeof phaseRequest>[]): AssessmentPlan {
  return {
    workflow: "full_assessment",
    phases,
    errorRecovery: {},
    planCreatedAt: "2026-12-14T08:00:00.000Z",
  }
}

const store = new EngagementStore(StoragePaths.db)

try {
  // ── M3 / M4 / M5: evidence + tool activity through the real TS writers ──
  try {
    const engagement = store.createEngagement(targetUrl, "full_assessment")
    const engagementId = engagement.id
    const findingId = `find-spine-${Date.now().toString(36)}`
    const now = new Date().toISOString()

    store.saveFindings(engagementId, [{
      id: findingId,
      title: "Canary evidence finding",
      severity: 3,
      confidence: 3,
      status: "PENDING",
      description: "Gate-1 spine canary evidence package",
      subtype: "sqli",
      tool: "spine_canary",
      phase: "scan",
      url: targetUrl,
      created_at: now,
      updated_at: now,
    }])

    const baseDir = StoragePaths.evidenceDir
    const collector = new EvidenceCollector(baseDir)

    const response = await fetch(targetUrl)
    const responseBody = await response.text()
    const requestText = `GET ${targetUrl} HTTP/1.1\nHost: 127.0.0.1\nConnection: close\n\n`
    const responseText = `HTTP/1.1 ${response.status} ${response.statusText}\nContent-Type: ${response.headers.get("content-type") || "text/html"}\n\n${responseBody}`

    const requestArtifact = await collector.saveRequest(engagementId, findingId, requestText)
    const responseArtifact = await collector.saveResponse(engagementId, findingId, responseText)

    const artifactStore = new ArtifactStore(baseDir)
    const manifest = await artifactStore.createPackage(
      engagementId,
      findingId,
      [requestArtifact, responseArtifact],
      {
        source_tool: "spine_canary",
        phase: "scan",
        target_url: targetUrl,
        parent_finding_id: findingId,
      },
    )
    const manifestPath = join(baseDir, engagementId, "artifacts", findingId, "manifest.json")
    const report = await verifyPackage(baseDir, engagementId, findingId)
    const intact = report.valid === true && report.integrity === "verified"

    result.m3 = {
      engagementId,
      findingId,
      baseDir,
      manifestPath,
      fileExists: existsSync(manifestPath),
      valid: report.valid,
      integrity: report.integrity,
      intact,
      errors: report.errors,
      hashAlgorithm: report.hashAlgorithm,
      packageHash: manifest.package_hash,
    }

    // M4 writer: saveEvidencePackage targets _ensureEngagementDb(engId), a
    // per-engagement SQLite file. Record that exact path for the canary.
    store.saveEvidencePackage(manifest.package_id, findingId, manifest.package_hash)
    result.m4 = {
      engagementId,
      findingId,
      packageId: manifest.package_id,
      writerDbPath: StoragePaths.engagementDbPath(engagementId),
      rootDbPath: StoragePaths.db,
    }

    // M5 writer: recordToolExecution also targets the per-engagement DB.
    store.recordToolExecution({
      engagementId,
      toolName: "spine_canary_probe",
      targetType: "http",
      capability: "http_probe",
      succeeded: true,
      durationMs: 1,
      target: targetUrl,
      outcomeClass: "NO_FINDING",
    })
    result.m5 = {
      engagementId,
      writerDbPath: StoragePaths.engagementDbPath(engagementId),
      rootDbPath: StoragePaths.db,
    }
  } catch (error) {
    result.m3 = { error: `${(error as Error).name}: ${(error as Error).message}` }
    result.m4 = { error: `${(error as Error).name}: ${(error as Error).message}` }
    result.m5 = { error: `${(error as Error).name}: ${(error as Error).message}` }
  }

  // ── M8: fail a phase, resume, re-read. The ledger already holds a
  // COMPLETED attempt for the same idempotency key, so an unsafe resume would
  // launder the FAILED phase/task to COMPLETED. ──
  try {
    const engagement = store.createEngagement("https://canary.example.test", "full_assessment")
    const engagementId = engagement.id
    store.updateStatus(engagementId, "INTERRUPTED")
    const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
    const failedAt = new Date(Date.parse(started) + 500).toISOString()
    const phaseId = "phase-scan"
    const taskId = `task-${phaseId}`

    const phaseRecord: PhaseRecord = {
      id: phaseId,
      engagementId,
      name: "scan",
      status: "FAILED",
      capabilities: [],
      executionMode: "sequential",
      startedAt: started,
      completedAt: failedAt,
      error: "injected phase failure",
      replanCycle: false,
    }
    store.savePhases(engagementId, [phaseRecord])

    const task = store.saveTask({
      taskId,
      engagementId,
      phaseId,
      objective: "scan",
      source: "plan",
      status: "PENDING",
      dependencies: [],
      priority: 1000,
      attemptCount: 0,
      evidenceReferences: [],
      dedupKey: `plan:${phaseId}`,
      createdAt: started,
      updatedAt: started,
    })
    forceTaskStatus(store, engagementId, task.taskId, "FAILED", "failed phase seed")

    store.recordTaskExecution({
      executionId: "exec-seed-duplicate",
      taskId,
      engagementId,
      idempotencyKey: `phase:${phaseId}`,
      attemptNumber: 1,
      status: "COMPLETED",
      workerIdentity: "seed",
      sideEffecting: true,
      resultReference: phaseId,
      evidenceReferences: [],
      startedAt: started,
      completedAt: failedAt,
      createdAt: started,
    })

    const phasesForPlan = [phaseRequest(phaseId, "scan", engagement.target)]
    store.saveCheckpoint(buildCheckpoint({
      engagement,
      plan: plan(phasesForPlan),
      phases: [phaseRecord],
      scope: scopeEntriesFor(engagement.target),
      budgetUsage: {
        llmCalls: 0,
        llmFailures: 0,
        inputTokens: 0,
        outputTokens: 0,
        costUsd: 0,
        costKnown: true,
        toolCalls: 0,
        requestCount: 0,
      },
      startedAt: started,
      now: new Date(Date.parse(started) + 1000),
    }))

    let message = ""
    let resumeError = ""
    try {
      message = await resumeCommand(engagementId, {
        storeOverride: store,
        bridgeOverride: {
          connect: async () => {},
          disconnect: async () => {},
        },
        executorOverride: {
          loadGates() {},
          setOnProgress() {},
          execute: async () => ({
            phaseId,
            status: "failed" as const,
            findings: [],
            artifacts: [],
            errors: ["resume must not execute the duplicate"],
            durationMs: 1,
          }),
        },
      })
    } catch (error) {
      resumeError = `${(error as Error).name}: ${(error as Error).message}`
    }

    const finalPhase = store.getPhases(engagementId).find((p) => p.id === phaseId)
    const finalTask = store.getTask(engagementId, taskId)
    const executions = store.getTaskExecutions(engagementId, taskId)

    result.m8 = {
      engagementId,
      dbPath: StoragePaths.engagementDbPath(engagementId),
      phaseId,
      taskId,
      phaseStatus: finalPhase?.status ?? null,
      taskStatus: finalTask?.status ?? null,
      executions: executions.map((execution) => ({
        id: execution.executionId,
        status: execution.status,
        idempotencyKey: execution.idempotencyKey,
        attemptNumber: execution.attemptNumber,
      })),
      message,
      resumeError,
    }
  } catch (error) {
    result.m8 = { error: `${(error as Error).name}: ${(error as Error).message}` }
  }
} finally {
  store.close()
}

if (resultPath) {
  mkdirSync(join(resultPath, ".."), { recursive: true })
  writeFileSync(resultPath, JSON.stringify(result, null, 2))
}
console.log(JSON.stringify(result, null, 2))
