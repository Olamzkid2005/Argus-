/**
 * Repair knowledge reuse — SPEC (within engagement) and Incremental
 * Intelligence (cross engagement), using the existing governance paths.
 *
 * Rules enforced here:
 *  - Only a *verified* repair produces a lesson. A failed, rejected,
 *    unconfirmed or escalated repair is never remembered as a solution.
 *  - SPEC retention within the current engagement goes through the existing
 *    `argus spec remember` CLI (tenant resolved from the engagement, redaction
 *    and scope isolation stay in the Python SPEC service); no new learning
 *    engine and no direct table writes.
 *  - Cross-engagement Incremental Intelligence is never written directly. It
 *    accumulates from SPEC through its existing verification/provenance gate
 *    (`accumulate_for_engagement`), which this module deliberately does not
 *    bypass: a code-repair lesson becomes eligible only when that existing
 *    gate admits it and the engagement's sharing policy allows it.
 *  - Lesson content (already redacted) is passed to the Python SPEC CLI via
 *    argv, never environment variables; no secret is expected in argv. The
 *    subprocess receives an allowlisted environment only (no provider keys and
 *    no ARGUS_* engagement variables).
 */

import { execFile } from "node:child_process"
import { resolve } from "node:path"

import { resolveDefaultPython } from "../bridge/mcp-client"
import { PROJECT_ROOT } from "../shared/path"
import { redactSecrets } from "./redaction"
import type { RepairRecord } from "./types"

export interface RepairLesson {
  repairId: string
  engagementId: string
  phrase: string
  meaning: string
  commitSha: string
  baseSha?: string
  repairBranch?: string
  changedFiles: string[]
  regressionTests: string[]
  riskClass?: string
  verificationSummary: string
}

export interface KnowledgeResult {
  specRecorded: boolean
  incrementalEligible: boolean
  incrementalSubmitted: boolean
  reason?: string
}

export interface SpecRunnerResult {
  exitCode: number
  stdout: string
  stderr: string
}

export type SpecRunner = (command: string[], options: { cwd: string; timeoutMs: number; env: NodeJS.ProcessEnv }) => Promise<SpecRunnerResult>

/** A repair is verified only with reproduction + passing checks + a commit. */
export function isVerifiedRepair(record: RepairRecord): boolean {
  if (record.status !== "AWAITING_INTEGRATION" && record.status !== "VERIFIED") return false
  if (!record.commitSha) return false
  const verification = record.verification
  if (!verification) return false
  if (verification.rejectedReason) return false
  if (!verification.reproduced) return false
  if (!verification.reproduction?.failedBefore || !verification.reproduction?.passedAfter) return false
  if (verification.checks.length === 0) return false
  return verification.checks.every((check) => check.passed)
}

export function buildRepairLesson(record: RepairRecord): RepairLesson | null {
  if (!isVerifiedRepair(record) || !record.engagementId) return null
  const phrase = redactSecrets(
    `internal defect in ${record.component ?? "argus"} (${record.errorType ?? "error"})`,
    200,
  )
  const meaning = redactSecrets(
    [
      `Root cause: ${record.rootCause ?? "not recorded"}`,
      `Correction verified on isolated repair branch ${record.repairBranch ?? "(unknown)"} (${record.commitSha?.slice(0, 12) ?? ""}).`,
      `Files: ${record.changedFiles.join(", ") || "none"}`,
      `Regression tests: ${record.regressionTests.join(", ") || "none"}`,
      `Verification: ${record.verification?.reproduction?.command ?? "n/a"} failed before and passed after; ${record.verification?.checks.length ?? 0} check(s) passed.`,
    ].join(" "),
    1_500,
  )
  return {
    repairId: record.id,
    engagementId: record.engagementId,
    phrase,
    meaning,
    commitSha: record.commitSha!,
    baseSha: record.baseSha,
    repairBranch: record.repairBranch,
    changedFiles: [...record.changedFiles],
    regressionTests: [...record.regressionTests],
    riskClass: record.riskClass,
    verificationSummary: `${record.verification?.checks.length ?? 0} checks passed; reproduction confirmed`,
  }
}

function defaultSpecRunner(): SpecRunner {
  return (command, options) =>
    new Promise((resolvePromise) => {
      try {
        execFile(
          command[0],
          command.slice(1),
          { cwd: options.cwd, timeout: options.timeoutMs, env: options.env, maxBuffer: 2 * 1024 * 1024 },
          (error, stdout, stderr) => {
            resolvePromise({
              exitCode: error ? (typeof (error as NodeJS.ErrnoException).code === "number" ? Number((error as NodeJS.ErrnoException).code) : 1) : 0,
              stdout: String(stdout ?? ""),
              stderr: String(stderr ?? ""),
            })
          },
        )
      } catch (error) {
        resolvePromise({ exitCode: 1, stdout: "", stderr: String(error) })
      }
    })
}

const SPEC_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LC_ALL",
  "VIRTUAL_ENV",
  "PYTHONPATH",
  "USER",
  "SYSTEMROOT",
] as const

/** Allowlisted subprocess environment: no provider keys or ARGUS_* variables. */
export function buildSpecEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const key of SPEC_ENV_ALLOWLIST) {
    const value = source[key]
    if (value !== undefined) env[key] = value
  }
  return env
}

export interface RecordLessonOptions {
  runner?: SpecRunner
  pythonCommand?: string
  workersDir?: string
  timeoutMs?: number
}

/**
 * Record a verified repair lesson in SPEC for its engagement.
 * Never throws; returns a structured result describing what was recorded.
 */
export async function recordRepairLesson(
  record: RepairRecord,
  options: RecordLessonOptions = {},
): Promise<KnowledgeResult> {
  const lesson = buildRepairLesson(record)
  if (!lesson) {
    return {
      specRecorded: false,
      incrementalEligible: false,
      incrementalSubmitted: false,
      reason: "repair is not verified — failed or unverified repairs are never recorded as lessons",
    }
  }

  // Cross-engagement eligibility follows existing II governance: the feature
  // flag plus an explicit sharing opt-in. Submission still happens only via
  // the existing accumulation gate, never from here.
  const iiEnabled = (process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE ?? "").trim().toLowerCase() !== "0"
  const sharingEnabled = (process.env.ARGUS_REPAIR_SHARE_KNOWLEDGE ?? "").trim().toLowerCase() === "1"
  const incrementalEligible = iiEnabled && sharingEnabled

  const specEnabled = (process.env.ARGUS_REPAIR_SPEC ?? "").trim().toLowerCase()
  if (["0", "false", "off", "disabled"].includes(specEnabled)) {
    return {
      specRecorded: false,
      incrementalEligible,
      incrementalSubmitted: false,
      reason: "SPEC repair lessons disabled by configuration",
    }
  }

  const runner = options.runner ?? defaultSpecRunner()
  const python = options.pythonCommand ?? resolveDefaultPython()
  const workersDir = options.workersDir ?? resolve(PROJECT_ROOT, "argus-workers")
  const argv = [
    python,
    "-m",
    "cli.main",
    "spec",
    "remember",
    "--phrase",
    lesson.phrase,
    "--meaning",
    lesson.meaning,
    "--engagement-id",
    lesson.engagementId,
    "--json",
  ]
  try {
    const result = await runner(argv, {
      cwd: workersDir,
      timeoutMs: options.timeoutMs ?? 20_000,
      env: buildSpecEnv(process.env),
    })
    if (result.exitCode === 0) {
      return {
        specRecorded: true,
        incrementalEligible,
        incrementalSubmitted: false,
        reason: incrementalEligible
          ? "recorded in engagement SPEC scope; cross-engagement accumulation remains subject to the existing Incremental Intelligence gate"
          : undefined,
      }
    }
    return {
      specRecorded: false,
      incrementalEligible,
      incrementalSubmitted: false,
      reason: redactSecrets(`SPEC lesson write failed (exit ${result.exitCode}): ${result.stderr.slice(0, 200)}`, 300),
    }
  } catch (error) {
    return {
      specRecorded: false,
      incrementalEligible,
      incrementalSubmitted: false,
      reason: redactSecrets(error instanceof Error ? error.message : String(error), 300),
    }
  }
}

/**
 * Record a verified mission observation in engagement SPEC.
 *
 * Reuses the same `argus spec remember` CLI path and allowlisted environment
 * as repair lessons; the Python SPEC service keeps tenant resolution,
 * redaction and scope isolation. Never called for unverified observations.
 */
export async function recordVerifiedSpecNote(
  input: { engagementId: string; phrase: string; meaning: string },
  options: RecordLessonOptions = {},
): Promise<boolean> {
  const engagementId = input.engagementId.trim()
  const phrase = redactSecrets(input.phrase, 200)
  const meaning = redactSecrets(input.meaning, 1_500)
  if (!engagementId || !phrase || !meaning) return false
  const runner = options.runner ?? defaultSpecRunner()
  const python = options.pythonCommand ?? process.env.ARGUS_PYTHON?.trim() ?? "python3"
  const workersDir = options.workersDir ?? resolve(PROJECT_ROOT, "argus-workers")
  const argv = [
    python,
    "-m",
    "cli.main",
    "spec",
    "remember",
    "--phrase",
    phrase,
    "--meaning",
    meaning,
    "--engagement-id",
    engagementId,
    "--json",
  ]
  try {
    const result = await runner(argv, {
      cwd: workersDir,
      timeoutMs: options.timeoutMs ?? 20_000,
      env: buildSpecEnv(process.env),
    })
    return result.exitCode === 0
  } catch {
    return false
  }
}
