// bun:sqlite is only available in Bun. We use createRequire for a lazy
// dynamic import so that under Node the error is a clear "Bun required"
// message at construction time rather than a cryptic module-not-found
// at import time (which would prevent the entire module from loading).
// NOTE: drizzle-orm/bun-sqlite must also be dynamically imported because it
// eagerly requires bun:sqlite at module level in its driver.cjs.
import { createRequire } from "node:module"

const _require = createRequire(import.meta.url)
type BunSqliteDatabaseConstructor = typeof import("bun:sqlite").Database

/**
 * Load the bun:sqlite Database class with a clear error if not running under Bun.
 * This avoids a module-level crash — the error only happens at construction time.
 */
function _loadBunSqlite(): BunSqliteDatabaseConstructor {
  try {
    return _require("bun:sqlite").Database as BunSqliteDatabaseConstructor
  } catch {
    throw new Error(
      "EngagementStore requires Bun's built-in bun:sqlite module.\n" +
      "Run this under `bun` — Node.js is not supported by the engagement store.\n" +
      "See https://bun.sh/docs/api/sqlite for details."
    )
  }
}

// Lazy drizzle loader — drizzle-orm/bun-sqlite eagerly requires bun:sqlite
// at module level in its driver.cjs, so we must load it dynamically via createRequire
// to keep the module importable under Node.js (it will only throw on construction).
type DrizzleFunction = (opts: { client: import("bun:sqlite").Database }) => ReturnType<typeof import("drizzle-orm/bun-sqlite")["drizzle"]>
let _drizzle: DrizzleFunction | null = null
function _loadDrizzle(): DrizzleFunction {
  if (!_drizzle) {
    _drizzle = _require("drizzle-orm/bun-sqlite").drizzle as DrizzleFunction
  }
  return _drizzle
}
import { eq, and, desc, asc, sql, SQL, type AnyColumn, type SQLWrapper, inArray } from "drizzle-orm"
import { join, dirname } from "path"
import { homedir, hostname } from "os"
import { mkdirSync, existsSync, readFileSync, writeFileSync, renameSync, rmSync } from "fs"
import { StoragePaths } from "../storage/paths"
import { ConfigLoader } from "../config/loader"
// Monotonic counter for engagement ID generation. Ensures deterministic
// sort-order tiebreaking when multiple engagements share the same
// millisecond-precision `created_at` timestamp. The secondary sort by
// `id DESC` is deterministic because higher counter values correspond to
// later-created engagements.
let _engagementSeq = 0

// Monotonic counter for audit log entries. Ensures entries with the same
// millisecond-precision `created_at` timestamp sort deterministically
// when ordered by `id DESC`.
let _auditSeq = 0

// Monotonic counter for tool_execution_log rows created in the same millisecond.
let _toolExecSeq = 0

// Monotonic counter for checkpoint rows created in the same millisecond.
let _checkpointSeq = 0
import {
  engagements,
  findings as findingsTable,
  phases as phasesTable,
  audit_log,
  tool_execution_log,
  evidence_packages,
  artifacts,
  workflow_snapshots,
  finding_analysis,
  extracted_credentials,
  engagement_checkpoints as engagementCheckpointsTable,
  STORAGE_VERSION_LEGACY,
  STORAGE_VERSION_PER_ENGAGEMENT,
  STORAGE_VERSION_ENCRYPTED,
} from "./schema.sql"
import { EncryptedDbHandle } from "../storage/encrypted-db"
import { EncryptionManager, keychainAccountName, keychainServiceName } from "../storage/encryption"
import type { EngagementState, PhaseRecord, EngagementStatus, PhaseStatus, IEngagementStore } from "./types"
import type { EngagementCheckpoint } from "./checkpoint"
import {
  validateEngagementTransition,
  validatePhaseTransition,
  validateTaskTransition,
  validateExecutionTransition,
  type TransitionOptions,
} from "./lifecycle"
import type {
  AssessmentTask,
  EngagementOwner,
  TaskExecutionRecord,
  TaskStatus,
} from "../orchestration/types"
import type { ExecutionMode } from "../shared/types"
import { Severity } from "../shared/types"
import type { FindingAnalysis, NormalizedFinding } from "../shared/types"
import { responseEvidenceFrom } from "../reporting/normalizer"

function defaultDbPath(): string {
  return StoragePaths.db
}

/** Root DB schema — only the engagements table (metadata + index). */
const ROOT_TABLE_SQL = `CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY, target TEXT NOT NULL, workflow TEXT NOT NULL,
    workflow_version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'CREATED',
    schema_version INTEGER NOT NULL DEFAULT 1, storage_version INTEGER NOT NULL DEFAULT ${STORAGE_VERSION_LEGACY},
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  )`

/**
 * Root-DB tool activity index. The Gate-1 spine contract requires
 * tool_execution_log rows in argus.db, and a host-level read of recent tool
 * activity needs them even when the per-engagement DB has not been opened.
 * Rows are still written to the per-engagement DB as the primary record.
 */
const ROOT_TOOL_EXECUTION_TABLE_SQL = [
  `CREATE TABLE IF NOT EXISTS tool_execution_log (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    tool_name TEXT NOT NULL, target_type TEXT NOT NULL, capability TEXT NOT NULL,
    succeeded INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
    target TEXT NOT NULL DEFAULT '', outcome_class TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_engagement ON tool_execution_log(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_tool ON tool_execution_log(tool_name)`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_capability ON tool_execution_log(capability)`,
]

/**
 * Self-maintenance repair records. These are host-level facts (an internal
 * defect of the Argus source tree), so they live in the root DB next to the
 * engagement index rather than inside one engagement's database — a defect can
 * be detected before or without an engagement, and one defect can affect
 * several engagements. The idempotent DDL matches the rest of this store, so
 * existing argus.db files gain the tables on the next open.
 */
const REPAIR_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS repair_records (
    id TEXT PRIMARY KEY,
    failure_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    engagement_id TEXT,
    run_id TEXT,
    component TEXT,
    error_type TEXT,
    status TEXT NOT NULL,
    fixer_identity TEXT,
    source_repo TEXT,
    base_sha TEXT,
    repair_branch TEXT,
    worktree_path TEXT,
    root_cause TEXT,
    risk_class TEXT,
    changed_files TEXT NOT NULL DEFAULT '[]',
    regression_tests TEXT NOT NULL DEFAULT '[]',
    verification TEXT,
    commit_sha TEXT,
    escalation_status TEXT,
    escalation TEXT,
    coordinator_decision TEXT,
    final_outcome TEXT,
    occurrences INTEGER NOT NULL DEFAULT 1,
    attempts INTEGER NOT NULL DEFAULT 0,
    owner_pid INTEGER,
    owner_host TEXT,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    dispatched_at INTEGER,
    completed_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_repair_records_fingerprint ON repair_records(fingerprint);
  CREATE INDEX IF NOT EXISTS idx_repair_records_status ON repair_records(status);
  CREATE INDEX IF NOT EXISTS idx_repair_records_engagement ON repair_records(engagement_id);
  CREATE TABLE IF NOT EXISTS repair_events (
    id TEXT PRIMARY KEY,
    repair_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    metadata TEXT,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_repair_events_repair ON repair_events(repair_id);
`

/** Phase 4.4.3: Add version column to existing engagements table (migration).
 *  SQLite ignores IF NOT EXISTS for ALTER TABLE ADD COLUMN if the column
 *  already exists, so this is safe to run on existing databases. */
const ADD_VERSION_COLUMN_SQL = `ALTER TABLE engagements ADD COLUMN version INTEGER NOT NULL DEFAULT 1`

/** Migration: add storage_version column to existing engagements table.
 *  Safe to run on existing databases — ALTER TABLE ADD COLUMN is a no-op
 *  if the column already exists. */
const ADD_STORAGE_VERSION_COLUMN_SQL = `ALTER TABLE engagements ADD COLUMN storage_version INTEGER NOT NULL DEFAULT ${STORAGE_VERSION_LEGACY}`

/** Migration: persist the continuity id that a resumed phase must reuse.
 *  Without the column a resumed run reaches the worker without a continuity id,
 *  and the worker (which treats continuity as opt-in) starts a fresh session
 *  instead of recovering the recorded one. Ran in try/catch like the others. */
const ADD_PHASE_CONTINUITY_COLUMN_SQL = `ALTER TABLE phases ADD COLUMN continuity_id TEXT`

/** Migration: persist the discovered endpoint of a finding (Stage 4.2).
 *  Object-access verification needs the URL the scanner actually observed, and
 *  a finding reloaded from storage must not lose it. ALTER TABLE is run in a
 *  try/catch, so existing databases get the column and new ones skip this. */
const ADD_FINDING_URL_COLUMN_SQL = `ALTER TABLE findings ADD COLUMN url TEXT`

/** Migration: persist the HTTP response a MEDIUM+ finding was derived from.
 *  Without it the scanner's evidence never survived the write, so a report
 *  could only repeat the claim. Ran in try/catch like the url migration. */
const ADD_FINDING_RESPONSE_EVIDENCE_SQL = `ALTER TABLE findings ADD COLUMN response_evidence TEXT`

/** Migration: persist verification proof and evidence packages on findings.
 *  Phase 12.2: a restart must reconstruct verified findings and proven goals;
 *  before these columns the proof was lost on the way to SQLite. */
const ADD_FINDING_VERIFICATION_RESULT_SQL = `ALTER TABLE findings ADD COLUMN verification_result TEXT`
const ADD_FINDING_EVIDENCE_SQL = `ALTER TABLE findings ADD COLUMN evidence TEXT`

/**
 * Per-engagement DB schema — all tables except engagements.
 * These are plain SQL strings passed directly to bun:sqlite's exec()
 * because drizzle's parameterized `sql` tag creates ? placeholders
 * that SQLite rejects in CREATE TABLE DEFAULT clauses.
 */
const PER_ENGAGEMENT_TABLE_SQL = [
  `CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    title TEXT NOT NULL, severity INTEGER NOT NULL, confidence INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING', description TEXT, subtype TEXT, cve TEXT, cwe TEXT,
    owasp TEXT, remediation TEXT, tool TEXT, phase TEXT, url TEXT, response_evidence TEXT,
    verification_result TEXT, evidence TEXT, created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL, finalized_at INTEGER, negative INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)`,
  `CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)`,
  `CREATE TABLE IF NOT EXISTS phases (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING', capabilities TEXT DEFAULT '[]',
    execution_mode TEXT, started_at INTEGER, completed_at INTEGER, error TEXT,
    replan_cycle INTEGER NOT NULL DEFAULT 0, continuity_id TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_phases_engagement ON phases(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_phases_engagement_replan ON phases(engagement_id, replan_cycle)`,
  `CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL, message TEXT NOT NULL, metadata TEXT DEFAULT '{}',
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_log_engagement ON audit_log(engagement_id)`,
  `CREATE TABLE IF NOT EXISTS tool_execution_log (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    tool_name TEXT NOT NULL, target_type TEXT NOT NULL, capability TEXT NOT NULL,
    succeeded INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
    target TEXT NOT NULL DEFAULT '', outcome_class TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_engagement ON tool_execution_log(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_tool ON tool_execution_log(tool_name)`,
  `CREATE INDEX IF NOT EXISTS idx_tool_exec_capability ON tool_execution_log(capability)`,
  `CREATE TABLE IF NOT EXISTS evidence_packages (
    id TEXT PRIMARY KEY, finding_id TEXT NOT NULL,
    package_hash TEXT NOT NULL, created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_evidence_packages_finding ON evidence_packages(finding_id)`,
  `CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY, package_id TEXT NOT NULL,
    path TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, type TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_artifacts_package ON artifacts(package_id)`,
  `CREATE TABLE IF NOT EXISTS workflow_snapshots (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    workflow_name TEXT NOT NULL, workflow_version INTEGER NOT NULL,
    workflow_yaml TEXT NOT NULL, created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_workflow_snapshots_engagement ON workflow_snapshots(engagement_id)`,
  `CREATE TABLE IF NOT EXISTS finding_analysis (
    finding_id TEXT PRIMARY KEY,
    explanation TEXT NOT NULL, impact TEXT NOT NULL, remediation TEXT NOT NULL,
    refs TEXT, model TEXT NOT NULL,
    generated_at INTEGER NOT NULL, finding_updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS extracted_credentials (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    credential_type TEXT NOT NULL, value TEXT NOT NULL,
    source_finding_type TEXT NOT NULL, source_endpoint TEXT NOT NULL,
    confidence REAL NOT NULL, replayed INTEGER NOT NULL DEFAULT 0,
    replay_target TEXT, replay_success INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_extracted_creds_engagement ON extracted_credentials(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_extracted_creds_type ON extracted_credentials(credential_type)`,
  `CREATE TABLE IF NOT EXISTS engagement_checkpoints (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
    created_at INTEGER NOT NULL, payload TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_engagement_checkpoints_engagement ON engagement_checkpoints(engagement_id)`,
  // Orchestration records (Workflow Runner v2): tasks, execution attempts.
  `CREATE TABLE IF NOT EXISTS assessment_tasks (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, phase_id TEXT,
    objective TEXT NOT NULL, source TEXT NOT NULL, source_id TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING', dependencies TEXT NOT NULL DEFAULT '[]',
    priority INTEGER NOT NULL DEFAULT 0, attempt_count INTEGER NOT NULL DEFAULT 0,
    execution_id TEXT, evidence_references TEXT NOT NULL DEFAULT '[]',
    capabilities TEXT, target TEXT, completion_contract TEXT, dedup_key TEXT NOT NULL,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_assessment_tasks_dedup ON assessment_tasks(engagement_id, dedup_key)`,
  `CREATE INDEX IF NOT EXISTS idx_assessment_tasks_engagement ON assessment_tasks(engagement_id)`,
  `CREATE INDEX IF NOT EXISTS idx_assessment_tasks_status ON assessment_tasks(status)`,
  `CREATE TABLE IF NOT EXISTS task_executions (
    id TEXT PRIMARY KEY, task_id TEXT NOT NULL, engagement_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL, attempt_number INTEGER NOT NULL,
    status TEXT NOT NULL, worker_identity TEXT, side_effecting INTEGER, result_reference TEXT,
    evidence_references TEXT NOT NULL DEFAULT '[]', failure_class TEXT,
    failure_detail TEXT, recovery_decision TEXT, checkpoint_id TEXT,
    started_at INTEGER, completed_at INTEGER, created_at INTEGER NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_task_executions_idempotency ON task_executions(engagement_id, idempotency_key, attempt_number)`,
  `CREATE INDEX IF NOT EXISTS idx_task_executions_task ON task_executions(engagement_id, task_id)`,
]

/** Root-DB orchestration tables: cross-process engagement ownership leases. */
const ORCHESTRATION_ROOT_SQL = `
  CREATE TABLE IF NOT EXISTS engagement_locks (
    engagement_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, pid INTEGER,
    host TEXT, claimed_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    fencing_token INTEGER NOT NULL DEFAULT 0
  )
`

function toEngagementState(row: typeof engagements.$inferSelect): EngagementState {
  return {
    id: row.id,
    target: row.target,
    workflow: row.workflow,
    workflowVersion: row.workflow_version,
    status: row.status as EngagementStatus,
    schemaVersion: row.schema_version,
    storageVersion: row.storage_version ?? STORAGE_VERSION_LEGACY,
    version: row.version ?? 1,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  }
}

function toPhaseRecord(row: typeof phasesTable.$inferSelect): PhaseRecord {
  return {
    id: row.id,
    engagementId: row.engagement_id,
    name: row.name,
    status: row.status as PhaseStatus,
    capabilities: row.capabilities ?? [],
    executionMode: (row.execution_mode ?? "sequential") as ExecutionMode,
    startedAt: row.started_at ? new Date(row.started_at).toISOString() : undefined,
    completedAt: row.completed_at ? new Date(row.completed_at).toISOString() : undefined,
    error: row.error ?? undefined,
    replanCycle: row.replan_cycle > 0,
    continuityId: row.continuity_id ?? undefined,
  }
}

function toFindingRow(finding: NormalizedFinding, engagementId: string): typeof findingsTable.$inferInsert {
  return {
    id: finding.id,
    engagement_id: engagementId,
    title: finding.title,
    severity: finding.severity,
    confidence: finding.confidence,
    status: finding.status,
    description: finding.description,
    subtype: finding.subtype,
    cve: finding.cve,
    cwe: finding.cwe,
    owasp: finding.owasp,
    remediation: finding.remediation,
    tool: finding.tool,
    phase: finding.phase,
    url: finding.url,
    // The workflow runner hands the store the worker's raw finding, whose
    // evidence still contains the http_response block; only a normalized
    // finding has it hoisted. Derive it here so no producer has to know.
    response_evidence:
      finding.responseEvidence ??
      responseEvidenceFrom(finding as unknown as Record<string, unknown>) ??
      null,
    verification_result: finding.verificationResult ?? null,
    evidence: finding.evidence ?? null,
    negative: finding.negative ?? false,
    created_at: finding.created_at ? new Date(finding.created_at).getTime() : Date.now(),
    updated_at: finding.updated_at ? new Date(finding.updated_at).getTime() : Date.now(),
    finalized_at: finding.finalized_at ? new Date(finding.finalized_at).getTime() : null,
  }
}

function toNormalizedFinding(row: typeof findingsTable.$inferSelect): NormalizedFinding {
  return {
    id: row.id,
    title: row.title,
    severity: row.severity,
    confidence: row.confidence,
    status: row.status as NormalizedFinding["status"],
    description: row.description ?? "",
    subtype: row.subtype ?? undefined,
    cve: row.cve ?? undefined,
    cwe: row.cwe ?? undefined,
    owasp: row.owasp ?? undefined,
    remediation: row.remediation ?? undefined,
    tool: row.tool ?? "unknown",
    phase: row.phase ?? "unknown",
    url: row.url ?? undefined,
    responseEvidence: (row.response_evidence ?? undefined) as NormalizedFinding["responseEvidence"],
    verificationResult: (row.verification_result ?? undefined) as NormalizedFinding["verificationResult"],
    evidence: (row.evidence ?? undefined) as NormalizedFinding["evidence"],
    negative: row.negative ? true : undefined,
    created_at: new Date(row.created_at).toISOString(),
    updated_at: new Date(row.updated_at).toISOString(),
    finalized_at: row.finalized_at ? new Date(row.finalized_at).toISOString() : undefined,
  }
}

/**
 * Findings types that are attack-surface inventory rather than issues.
 *
 * A crawler reports one finding per URL; a 21-page site became 782 rows in
 * the church-site engagement, 866 of its 877 findings INFO. That is a list of
 * pages, not 782 problems, and it drowns the findings that matter. These are
 * rolled up into one informational row per tool and type.
 */
const INVENTORY_SUBTYPES = new Set([
  "DISCOVERED_ENDPOINT",
  "CRAWLED_ENDPOINT",
  "HTTP_ENDPOINT",
  "KNOWN_URL",
  "HISTORICAL_URL",
  "DIRECTORY_FOUND",
  "SUBDOMAIN",
  "SUBDOMAIN_DISCOVERY",
  "SUBDOMAIN_PERMUTATION",
  "TECH_DETECTED",
  "TECHNOLOGY_DETECTED",
])

const INVENTORY_LABELS: Record<string, string> = {
  DISCOVERED_ENDPOINT: "Endpoint",
  CRAWLED_ENDPOINT: "Endpoint",
  HTTP_ENDPOINT: "Endpoint",
  KNOWN_URL: "URL",
  HISTORICAL_URL: "URL",
  DIRECTORY_FOUND: "Directory",
  SUBDOMAIN: "Subdomain",
  SUBDOMAIN_DISCOVERY: "Subdomain",
  SUBDOMAIN_PERMUTATION: "Subdomain",
  TECH_DETECTED: "Technology",
  TECHNOLOGY_DETECTED: "Technology",
}

/**
 * INFO rows that are observations, not defects, and whose emitting tool never
 * set a subtype. dnsx wrote eleven separate "Host resolves: … -> no A record"
 * rows and the recon shims wrote one negative per check; both read as findings
 * in the report. Classified at the write choke point so new tools that report
 * a sentence instead of a subtype still collapse.
 */
const OBSERVATION_TITLE_PATTERNS: [RegExp, string][] = [
  [/^host resolves:/i, "DNS_OBSERVATION"],
  [/^dns resolution complete/i, "DNS_OBSERVATION"],
  [/^subdomain enumeration complete/i, "SUBDOMAIN_CHECK_NEGATIVE"],
  [/^url discovery complete/i, "URL_CHECK_NEGATIVE"],
  [/^parameter discovery complete/i, "PARAMETER_CHECK_NEGATIVE"],
  [/^waf (fingerprint|detection) complete/i, "WAF_CHECK_NEGATIVE"],
]

const OBSERVATION_LABELS: Record<string, string> = {
  DNS_OBSERVATION: "DNS observation",
  SUBDOMAIN_CHECK_NEGATIVE: "Subdomain check",
  URL_CHECK_NEGATIVE: "URL check",
  PARAMETER_CHECK_NEGATIVE: "Parameter check",
  WAF_CHECK_NEGATIVE: "WAF check",
}

/**
 * The inventory type a finding belongs to, or undefined when it is not
 * inventory. Explicit subtypes always win; the title fallback only applies to
 * an INFO row that never got one.
 */
function inventorySubtypeFor(finding: NormalizedFinding): string | undefined {
  // Anything a scanner rated LOW or above keeps its own row, whatever its
  // subtype says.
  if (finding.severity > Severity.INFO) return undefined
  const subtype = (finding.subtype ?? "").toUpperCase()
  if (INVENTORY_SUBTYPES.has(subtype)) return subtype
  if (subtype) return undefined
  const title = finding.title ?? ""
  for (const [pattern, name] of OBSERVATION_TITLE_PATTERNS) {
    if (pattern.test(title)) return name
  }
  return undefined
}

/** How many concrete URLs an inventory row shows before summarising. */
const INVENTORY_SAMPLE_SIZE = 10

/**
 * Collapse per-URL recon output into one INFO row per (tool, subtype).
 *
 * Only inventory types at INFO severity are touched; anything a scanner rated
 * LOW or above is left exactly as it was reported. The row's title and url are
 * stable across phases so re-saving updates the same row instead of piling up
 * a new one for every partial crawl.
 */
export function rollupInventoryFindings(records: NormalizedFinding[]): NormalizedFinding[] {
  const kept: NormalizedFinding[] = []
  const groups = new Map<
    string,
    { first: NormalizedFinding; urls: Set<string>; seen: number }
  >()

  for (const record of records) {
    const subtype = inventorySubtypeFor(record)
    if (!subtype) {
      kept.push(record)
      continue
    }
    const key = `${record.tool}::${subtype}`
    const group = groups.get(key)
    if (!group) {
      groups.set(key, {
        first: record,
        urls: new Set(record.url ? [record.url] : []),
        seen: 1,
      })
      continue
    }
    group.seen += 1
    if (record.url) group.urls.add(record.url)
  }

  for (const [key, group] of groups) {
    const subtype = key.slice(key.indexOf("::") + 2)
    const label = INVENTORY_LABELS[subtype] ?? OBSERVATION_LABELS[subtype] ?? "Asset"
    const count = Math.max(group.urls.size, group.seen)
    const samples = [...group.urls].slice(0, INVENTORY_SAMPLE_SIZE)
    const sampleText = samples.length > 0 ? `\n\nFirst ${samples.length}:\n${samples.map((u) => `- ${u}`).join("\n")}` : ""

    kept.push({
      ...group.first,
      id: `rollup-${key}`,
      title: `${label} inventory — ${group.first.tool}`,
      subtype,
      severity: Severity.INFO,
      description:
        `${count} ${label.toLowerCase()}${count === 1 ? "" : "s"} observed by ${group.first.tool}.` +
        sampleText,
      url: undefined,
    })
  }

  return kept
}

/**
 * The host a finding is about, for grouping duplicates. Falls back to the URL
 * embedded in the title ("Missing csp: https://host/") because most scanner
 * findings carry no separate url field.
 */
function hostFromFinding(finding: NormalizedFinding): string {
  const sources = [finding.url ?? "", finding.title ?? "", finding.description ?? ""]
  for (const source of sources) {
    const match = source.match(/https?:\/\/([^/\s]+)/i)
    if (match) return match[1]!.toLowerCase()
  }
  return ""
}

/**
 * The problem a finding names, when its title states it plainly. Deliberately
 * narrow: only defects that two tools routinely describe in different words.
 * Anything not in this table keeps its own row.
 */
function duplicateRootCauseProblem(finding: NormalizedFinding): string | undefined {
  const title = (finding.title ?? "").toLowerCase()

  // Titles spell the header either way — "Missing x frame options" from the
  // type-derived headline, "X-Frame-Options" from a tool's own wording.
  if (/missing csp|content[- ]security[- ]policy/.test(title)) return "missing-csp"
  if (/missing hsts|strict[- ]transport[- ]security/.test(title)) return "missing-hsts"
  if (/x[- ]frame[- ]options/.test(title)) return "missing-x-frame-options"
  if (/x[- ]content[- ]type[- ]options/.test(title)) return "missing-x-content-type-options"
  if (/referrer[- ]policy/.test(title)) return "missing-referrer-policy"
  if (/permissions[- ]policy/.test(title)) return "missing-permissions-policy"
  if (/prototype pollution/.test(title)) return "prototype-pollution"
  if (/insecure cookie/.test(title)) return "insecure-cookie"
  const port = title.match(/open port[^0-9]*(\d+)/)
  if (port) return `open-port-${port[1]}`
  return undefined
}

/**
 * Collapse the same problem reported by two tools into one finding, keeping
 * the most severe assessment and whatever response evidence came with it.
 *
 * The church-site engagement listed missing CSP twice (web_scanner and
 * browser_security_operator) and ports 22/80/443 three times (nmap, naabu,
 * uncover). A reader cannot tell whether that is two problems or one.
 */
export function mergeDuplicateFindings(records: NormalizedFinding[]): NormalizedFinding[] {
  const groups = new Map<string, { finding: NormalizedFinding; tools: Set<string>; count: number }>()
  const untouched: NormalizedFinding[] = []

  for (const record of records) {
    const problem = duplicateRootCauseProblem(record)
    if (!problem) {
      untouched.push(record)
      continue
    }
    const host = hostFromFinding(record)
    const key = `${problem}::${host || "*"}`
    // "Missing csp: /" carries no host while the same problem from another
    // tool names the site. Within one engagement, a hostless finding of the
    // same problem belongs to that problem's group.
    let group = groups.get(key)
    if (!group && host) group = groups.get(`${problem}::*`)
    if (!group) {
      groups.set(key, {
        finding: { ...record },
        tools: new Set([record.tool]),
        count: 1,
      })
      continue
    }
    group.count += 1
    group.tools.add(record.tool)
    const kept = group.finding
    if (record.severity > kept.severity) {
      // Keep the id stable across writes, but take the worse assessment.
      group.finding = {
        ...record,
        id: kept.id,
        responseEvidence: record.responseEvidence ?? kept.responseEvidence,
      }
    } else if (!kept.responseEvidence && record.responseEvidence) {
      kept.responseEvidence = record.responseEvidence
    }
  }

  const merged: NormalizedFinding[] = []
  for (const group of groups.values()) {
    const finding = group.finding
    if (group.count > 1) {
      const tools = [...group.tools].join(", ")
      const note = `Reported by ${tools} (${group.count} findings merged).`
      finding.description = finding.description ? `${finding.description}\n\n${note}` : note
    }
    merged.push(finding)
  }

  return [...untouched, ...merged]
}

function parseJsonArray(raw: unknown): string[] {
  if (typeof raw !== "string" || raw.length === 0) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((value): value is string => typeof value === "string") : []
  } catch {
    return []
  }
}

function isoOrUndefined(raw: unknown): string | undefined {
  return typeof raw === "number" ? new Date(raw).toISOString() : undefined
}

function toAssessmentTask(row: Record<string, unknown>): AssessmentTask {
  let capabilities: string[] | undefined
  if (typeof row.capabilities === "string" && row.capabilities.length > 0) {
    try {
      const parsed = JSON.parse(row.capabilities)
      if (Array.isArray(parsed)) capabilities = parsed.filter((v): v is string => typeof v === "string")
    } catch { /* keep undefined */ }
  }
  let completionContract: AssessmentTask["completionContract"]
  if (typeof row.completion_contract === "string" && row.completion_contract.length > 0) {
    try {
      const parsed = JSON.parse(row.completion_contract) as Record<string, unknown>
      if (parsed && typeof parsed === "object") {
        completionContract = {
          ...(typeof parsed.requiredEvidenceCount === "number"
            ? { requiredEvidenceCount: parsed.requiredEvidenceCount }
            : {}),
          ...(typeof parsed.verificationRequired === "boolean"
            ? { verificationRequired: parsed.verificationRequired }
            : {}),
        }
      }
    } catch { /* keep undefined */ }
  }
  return {
    taskId: String(row.id),
    engagementId: String(row.engagement_id),
    phaseId: typeof row.phase_id === "string" ? row.phase_id : undefined,
    objective: String(row.objective),
    source: String(row.source) as AssessmentTask["source"],
    sourceId: typeof row.source_id === "string" ? row.source_id : undefined,
    status: String(row.status) as TaskStatus,
    dependencies: parseJsonArray(row.dependencies),
    priority: Number(row.priority ?? 0),
    attemptCount: Number(row.attempt_count ?? 0),
    executionId: typeof row.execution_id === "string" ? row.execution_id : undefined,
    evidenceReferences: parseJsonArray(row.evidence_references),
    capabilities,
    target: typeof row.target === "string" && row.target.length > 0 ? row.target : undefined,
    completionContract,
    dedupKey: String(row.dedup_key),
    createdAt: new Date(Number(row.created_at)).toISOString(),
    updatedAt: new Date(Number(row.updated_at)).toISOString(),
  }
}

function toTaskExecutionRecord(row: Record<string, unknown>): TaskExecutionRecord {
  return {
    executionId: String(row.id),
    taskId: String(row.task_id),
    engagementId: String(row.engagement_id),
    idempotencyKey: String(row.idempotency_key),
    attemptNumber: Number(row.attempt_number),
    status: String(row.status) as TaskExecutionRecord["status"],
    workerIdentity: typeof row.worker_identity === "string" ? row.worker_identity : undefined,
    sideEffecting: typeof row.side_effecting === "number" ? row.side_effecting === 1 : undefined,
    resultReference: typeof row.result_reference === "string" ? row.result_reference : undefined,
    evidenceReferences: parseJsonArray(row.evidence_references),
    failureClass: typeof row.failure_class === "string" ? (row.failure_class as TaskExecutionRecord["failureClass"]) : undefined,
    failureDetail: typeof row.failure_detail === "string" ? row.failure_detail : undefined,
    recoveryDecision: typeof row.recovery_decision === "string" ? row.recovery_decision : undefined,
    checkpointId: typeof row.checkpoint_id === "string" ? row.checkpoint_id : undefined,
    startedAt: isoOrUndefined(row.started_at),
    completedAt: isoOrUndefined(row.completed_at),
    createdAt: new Date(Number(row.created_at)).toISOString(),
  }
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM"
  }
}

export class EngagementStore implements IEngagementStore {
  private rootDb: ReturnType<DrizzleFunction>
  private _rootSqlite: InstanceType<BunSqliteDatabaseConstructor>
  readonly dbPath: string

  /** Cached per-engagement DB handles (engagementId → { db, lastAccessed, encryptedHandle? }). */
  private engagementDbs = new Map<string, { db: InstanceType<BunSqliteDatabaseConstructor>; drizzle: ReturnType<DrizzleFunction>; lastAccessed: number; encryptedHandle?: EncryptedDbHandle }>()
  /** Auto-close idle engagement DB handles after 5 minutes. */
  private static readonly ENGAGEMENT_DB_TIMEOUT_MS = 5 * 60 * 1000
  /** Interval handle for periodic cleanup of stale engagement handles. */
  private _cleanupTimer: ReturnType<typeof setInterval> | null = null

  /**
   * When set to true, all per-engagement databases will be encrypted at rest
   * using AES-256-GCM. Existing plaintext DBs are migrated on first access.
   *
   * Defaults to true. Controlled by `storage.encryption.enabled` in config.
   * When enabled and no master key exists, one is auto-generated on first use
   * via EncryptionManager.ensureKeySync().
   *
   * Set this from the CLI handler after checking `storage.encryption.enabled`
   * in config and confirming the master key is loaded.
   *
   * This is automatically synced from config on construction (project + user
   * config). You can also call syncEncryptionFromConfig() manually.
   */
  static encryptionEnabled = true

  /**
   * Sync the encryptionEnabled flag from user and project config files.
   *
   * Checks both `~/.argus/config.yaml` (user config) and `./argus.config.yaml`
   * (project config) for `storage.encryption.enabled: true`. Project config
   * takes precedence over user config.
   *
   * Can be called at any time, including before any EngagementStore is created.
   * The constructor calls this automatically.
   */
  static syncEncryptionFromConfig(): void {
    // Check user config first
    const userConfig = ConfigLoader.loadUserConfig()
    const userEnabled = userConfig.storage?.encryption?.enabled

    // Check project config (takes precedence)
    const projectConfig = ConfigLoader.loadProjectConfig()
    const projectEnabled = projectConfig.storage?.encryption?.enabled

    // Project config overrides user config
    if (projectEnabled !== undefined) {
      EngagementStore.encryptionEnabled = projectEnabled
    } else if (userEnabled !== undefined) {
      EngagementStore.encryptionEnabled = userEnabled
    }
    // If neither is set, remains at default (true)

    // Load an existing master key. Never create one here.
    //
    // This runs from the EngagementStore constructor, which is on the path of
    // every command — including read-only ones like `argus engagements` and
    // `doctor`. It used to call `ensureKeySync()`, which *mints* a key when it
    // cannot read one, and that had two consequences:
    //
    //   1. On macOS the write goes through SecKeychainAddGenericPassword, which
    //      can block indefinitely on the keychain authorization dialog.
    //      Reproduced: `argus engagements` hung in `defaultKeychainUI →
    //      AuthorizationCopyRights` with no output, from a plain listing.
    //   2. Worse, "cannot read" is not "does not exist". A process whose HOME
    //      has no keychain search list fails the read, so a *brand-new* key was
    //      generated and stored — silently rotating the master key and making
    //      every previously encrypted engagement and evidence package
    //      undecryptable. That is the same data-destroying failure the test
    //      suite caused, reachable from ordinary command startup.
    //
    // Creating a key is `argus encryption init`'s job (commands/encryption.ts).
    if (EngagementStore.encryptionEnabled) {
      if (EncryptionManager.loadKeySync() === null) {
        // Missing key is NOT an implicit opt-out. Protected writes must fail
        // closed; only an explicit operator override may downgrade this process
        // to plaintext. Read-only commands still work because opening an
        // existing encrypted engagement reports the missing key on access.
        if (EngagementStore.allowPlaintextOverride()) {
          EngagementStore.encryptionEnabled = false
        }
        EngagementStore.warnMissingMasterKeyOnce()
      }
    }
  }

  /**
   * Explicit, operator-supplied opt-out of encryption-at-rest for this
   * process. Setting storage.encryption.enabled: false in config is one form;
   * the environment override exists for recovery/CI scenarios where the key
   * cannot be loaded. An absent key alone never selects this path.
   */
  static allowPlaintextOverride(): boolean {
    for (const name of [
      "ARGUS_ALLOW_PLAINTEXT_FALLBACK",
      "ARGUS_ALLOW_UNENCRYPTED_STORAGE",
    ]) {
      const value = (process.env[name] || "").trim().toLowerCase()
      if (value === "1" || value === "true" || value === "yes") return true
    }
    return false
  }

  /** Require a usable master key before any protected write. */
  private static requireWriteKey(engagementId: string): Buffer {
    const masterKey = EncryptionManager.loadKeySync()
    if (masterKey) return masterKey
    const location = EncryptionManager.isFileBased()
      ? `key file "${join(StoragePaths.basePath, ".master-key.enc")}"`
      : `keychain service "${keychainServiceName()}", account "${keychainAccountName()}"`
    throw new Error(
      `Cannot write protected engagement data for ${engagementId}: no master key ` +
      `could be loaded (${location}). Refusing to write plaintext. ` +
      "Run `argus encryption init` to create the key, or explicitly opt out " +
      "with storage.encryption.enabled: false or ARGUS_ALLOW_PLAINTEXT_FALLBACK=1.",
    )
  }

  /**
   * Tell the operator, once per process, that encryption is configured but no
   * master key could be loaded. Without this the store would quietly fall back
   * to plaintext.
   */
  private static _warnedMissingKey = false
  private static _missingKeyWarning: string | null = null

  /**
   * Take the startup warning for display in the TUI. Writing it to stderr
   * while the TUI owns the terminal paints over the alternate screen and
   * garbles the frame, so the TUI shows this through a toast instead.
   */
  static takeMissingMasterKeyWarning(): string | null {
    const warning = EngagementStore._missingKeyWarning
    EngagementStore._missingKeyWarning = null
    return warning
  }

  private static warnMissingMasterKeyOnce(): void {
    if (EngagementStore._warnedMissingKey) return
    EngagementStore._warnedMissingKey = true

    const fileBased = EncryptionManager.isFileBased()
    const location = fileBased
      ? `key file "${join(StoragePaths.basePath, ".master-key.enc")}"`
      : `keychain service "${keychainServiceName()}", account "${keychainAccountName()}"`
    const fix = fileBased
      ? "Run `argus encryption init --passphrase <your-passphrase>` to create a master key."
      : "Run `argus encryption init` to create a master key."

    const overridden = EngagementStore.allowPlaintextOverride()
    EngagementStore._missingKeyWarning = overridden
      ? `No master key could be loaded (${location}). Plaintext fallback is explicitly enabled for this run. ${fix}`
      : `No master key could be loaded (${location}). Protected writes are blocked; ` +
        `existing encrypted engagements cannot be opened until the key is restored. ${fix}`

    // The TUI owns the terminal (alternate screen + raw mode), so a stderr
    // write lands on top of the rendered frame. Leave the message for the UI.
    if (process.env.ARGUS_MODE === "1") return

    process.stderr.write(
      `[Argus] WARNING: storage.encryption.enabled is true but no master key could be loaded ` +
      `(${location}).\n` +
      (overridden
        ? "         Plaintext fallback was explicitly enabled by the operator.\n"
        : "         Protected writes are blocked; set storage.encryption.enabled: false or\n" +
          "         ARGUS_ALLOW_PLAINTEXT_FALLBACK=1 to opt into plaintext explicitly.\n") +
      `         ${fix}\n`,
    )
  }

  private static finalizer = new FinalizationRegistry((sqlite: { close(): void }) => {
    try { sqlite.close() } catch { /* finalizer best-effort */ }
  })

  constructor(dbPath?: string) {
    this.dbPath = dbPath ?? defaultDbPath()
    const dir = dirname(this.dbPath)
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true })
    }
    // Lazy-load bun:sqlite — gives a clear "Bun required" error under Node
    const BunSqliteDatabase = _loadBunSqlite()
    this._rootSqlite = new BunSqliteDatabase(this.dbPath)
    this._rootSqlite.exec("PRAGMA journal_mode = WAL")
    this._rootSqlite.exec("PRAGMA foreign_keys = ON")
    this._rootSqlite.exec("PRAGMA busy_timeout = 5000")
    // Lazy-load drizzle-orm/bun-sqlite — same reason as bun:sqlite, its
    // driver.cjs eagerly requires bun:sqlite at module level
    const drizzle = _loadDrizzle()
    this.rootDb = drizzle({ client: this._rootSqlite })
    this._ensureRootTables()
    // Seed sequence counters from existing data so they persist across restarts
    this._seedCounters()
    // Sync the encryption-enabled flag from config
    EngagementStore.syncEncryptionFromConfig()

    EngagementStore.finalizer.register(this, this._rootSqlite)

    // Periodic cleanup of stale per-engagement DB handles (every 2 minutes).
    // Use unref() so the timer doesn't keep the process alive.
    this._cleanupTimer = setInterval(() => this._closeStaleEngagementDbs(), 120_000)
    this._cleanupTimer.unref()
  }

  /**
   * Close the engagement store, releases all resources.
   * Retries encrypted handle close failures up to 3 times (blocker 24).
   */
  close(): void {
    EngagementStore.finalizer.unregister(this)
    this._closeAllEngagementDbs()
    if (this._cleanupTimer) {
      clearInterval(this._cleanupTimer)
      this._cleanupTimer = null
    }
    try { this._rootSqlite.close() } catch { /* already closed */ }
  }

  private static readonly RETRY_CLOSE_ATTEMPTS = 3
  private static readonly RETRY_CLOSE_BACKOFF_MS = 100

  /**
   * Close an encrypted DB handle with retry logic (blocker 24).
   * If close() fails, the temp decrypted file remains on disk with
   * plaintext data — retrying reduces the window of exposure.
   */
  private _closeEncryptedHandleWithRetry(handle: EncryptedDbHandle): void {
    for (let attempt = 1; attempt <= EngagementStore.RETRY_CLOSE_ATTEMPTS; attempt++) {
      try {
        handle.close()
        return  // Success — exit immediately
      } catch (err) {
        if (attempt < EngagementStore.RETRY_CLOSE_ATTEMPTS) {
          console.warn(
            `[store] Encrypted handle close attempt ${attempt}/${EngagementStore.RETRY_CLOSE_ATTEMPTS} failed, retrying: ${(err as Error).message}`
          )
          // Exponential backoff
          const delay = EngagementStore.RETRY_CLOSE_BACKOFF_MS * Math.pow(2, attempt - 1)
          // Synchronous sleep — bun:sqlite close() doesn't support async
          const deadline = Date.now() + delay
          while (Date.now() < deadline) { /* busy-wait */ }
        } else {
          console.error(
            `[store] Encrypted handle close failed after ${EngagementStore.RETRY_CLOSE_ATTEMPTS} attempts: ${(err as Error).message}. ` +
            `Temporary decrypted file may remain on disk.`
          )
        }
      }
    }
  }

  // ── Per-engagement DB handle management ──

  /**
   * Determine whether an engagement is already encrypted.
   * Only checks storage_version >= 3. The 2→3 migration is handled
   * in _ensureEngagementDb before any DB handle is opened.
   */
  private static _isEncrypted(eng: EngagementState): boolean {
    return eng.storageVersion >= STORAGE_VERSION_ENCRYPTED
  }

  /**
   * Get or create a drizzle-wrapped per-engagement DB handle.
   * Opens the per-engagement DB file on first access, creating it
   * with the full schema (foreign keys disabled — the engagements
   * table lives in the root DB).
   *
   * For storage_version >= 3 (encrypted), uses EncryptedDbHandle to
   * transparently decrypt the database on open and encrypt on close.
   * The master key must be preloaded via EncryptionManager.getMasterKey();
   * if not cached, a clear error is thrown.
   *
   * **Hybrid lazy migration:** If the per-engagement DB file doesn't
   * exist but the engagement exists in the root DB with
   * `storage_version = 1` (legacy), the engagement's data is still
   * readable from the root DB. On first WRITE to a legacy engagement,
   * the per-engagement DB is created and data is migrated.
   */
  private _getEngagementDb(engagementId: string): { db: InstanceType<BunSqliteDatabaseConstructor>; drizzle: ReturnType<DrizzleFunction> } | null {
    const cached = this.engagementDbs.get(engagementId)
    if (cached) {
      cached.lastAccessed = Date.now()
      return cached
    }

    const engPath = StoragePaths.engagementDbPath(engagementId)
    const eng = this.getEngagement(engagementId)
    if (!eng) return null

    // If per-engagement DB doesn't exist yet, don't auto-create for reads
    // from legacy engagements — the caller will fall back to root DB reads.
    if (!existsSync(engPath) && !EngagementStore._isEncrypted(eng)) {
      return null
    }

    // ── Encrypted DB path (storage_version >= 3) ──
    if (EngagementStore._isEncrypted(eng)) {
      // loadKeySync() refreshes an expired cache entry (5-minute TTL) from the
      // keychain; getCachedMasterKey() alone returns null once an assessment
      // has been running longer than the TTL.
      const masterKey = EncryptionManager.loadKeySync()
      if (!masterKey) {
        throw new Error(
          `Cannot open encrypted engagement ${engagementId}: master key not loaded. ` +
          "Call EncryptionManager.getMasterKey() before using encrypted engagements. " +
          "Run `argus encryption init` if no key exists."
        )
      }

      const handle = EncryptedDbHandle.openSync(engPath, masterKey, engagementId)
      const sqlite = handle.getDatabase()

      const drizzle = _loadDrizzle()
      const wrapped = drizzle({ client: sqlite })
      this._ensurePerEngagementTables(sqlite)

      const entry = { db: sqlite, drizzle: wrapped, lastAccessed: Date.now(), encryptedHandle: handle }
      this.engagementDbs.set(engagementId, entry)
      return entry
    }

    // ── Plaintext DB path (storage_version === 2) ──
    if (!existsSync(engPath)) return null

    const BunSqliteDatabase = _loadBunSqlite()
    const sqlite = new BunSqliteDatabase(engPath)
    sqlite.exec("PRAGMA journal_mode = WAL")
    sqlite.exec("PRAGMA foreign_keys = OFF")  // FK targets are in the root DB
    sqlite.exec("PRAGMA busy_timeout = 5000")

    const drizzle = _loadDrizzle()
    const wrapped = drizzle({ client: sqlite })
    this._ensurePerEngagementTables(sqlite)

    const entry = { db: sqlite, drizzle: wrapped, lastAccessed: Date.now() }
    this.engagementDbs.set(engagementId, entry)
    return entry
  }

  /**
   * Ensure a per-engagement DB exists for the given engagement.
   * Creates the file and tables if missing. Marks the engagement
   * as `storage_version = 2` (or 3 if encrypted) in the root DB.
   *
   * For encrypted engagements (storage_version >= 3), uses
   * EncryptedDbHandle which manages transparent encrypt/decrypt
   * and temp file lifecycle.
   *
   * Plaintext → encrypted migration (2 → 3):
   * When encryptionEnabled is true and the engagement's storage_version
   * is 2, the existing plaintext DB file is encrypted in-place on first
   * access. The migration happens BEFORE _getEngagementDb is called,
   * so that _getEngagementDb sees the updated storage_version=3 and
   * opens via the encrypted path.
   */
  private _ensureEngagementDb(engagementId: string): { db: InstanceType<BunSqliteDatabaseConstructor>; drizzle: ReturnType<DrizzleFunction> } {
    const engPath = StoragePaths.engagementDbPath(engagementId)
    const engDir = dirname(engPath)
    if (!existsSync(engDir)) {
      mkdirSync(engDir, { recursive: true })
    }

    // Read the engagement's current storage_version BEFORE _getEngagementDb
    // caches any handle, so we can perform 2→3 migration first.
    const eng = this.getEngagement(engagementId)
    const wasLegacy = eng?.storageVersion === STORAGE_VERSION_LEGACY

    // ── Encryption path (new or migration 2 → 3) ──
    // Encryption is the default for new engagements. A missing key is a hard
    // error here: silently creating a plaintext database would defeat the
    // operator's protection setting. Only an explicit opt-out (config false or
    // env override) reaches the plaintext branch below.
    if (EngagementStore.encryptionEnabled) {
      const masterKey = EngagementStore.requireWriteKey(engagementId)
      const needsMigration = eng?.storageVersion === STORAGE_VERSION_PER_ENGAGEMENT

      // A read may already have cached the open plaintext handle. Close it
      // before the file is renamed and its WAL removed; reusing that handle
      // would write into a database that no longer exists (SQLITE_IOERR).
      this._evictEngagementDb(engagementId)
      if (needsMigration && existsSync(engPath)) {
        this._migratePlaintextToEncrypted(engPath, masterKey, engagementId)
      }

      // Bump storage_version to 3 before opening so _getEngagementDb takes
      // the encrypted path (and EncryptedDbHandle creates a fresh encrypted
      // temp database when the encrypted file does not yet exist).
      if (!eng || eng.storageVersion < STORAGE_VERSION_ENCRYPTED) {
        this.rootDb.update(engagements)
          .set({ storage_version: STORAGE_VERSION_ENCRYPTED, updated_at: Date.now() })
          .where(eq(engagements.id, engagementId))
          .run()
      }

      const pe = this._getEngagementDb(engagementId)
      if (!pe) {
        throw new Error(`Cannot open encrypted engagement database for ${engagementId}`)
      }
      // Legacy data still lives in the root DB; copy it into the newly
      // encrypted per-engagement database on its first write.
      if (wasLegacy) {
        this._migrateLegacyEngagement(engagementId, true)
      }
      return pe
    }

    // Try cached or existing plaintext DB
    const cached = this._getEngagementDb(engagementId)
    if (cached) return cached

    // ── Create new per-engagement DB (explicit opt-out only) ──
    const BunSqliteDatabase = _loadBunSqlite()
    const sqlite = new BunSqliteDatabase(engPath)
    sqlite.exec("PRAGMA journal_mode = WAL")
    sqlite.exec("PRAGMA foreign_keys = OFF")
    sqlite.exec("PRAGMA busy_timeout = 5000")

    const drizzle = _loadDrizzle()
    const wrapped = drizzle({ client: sqlite })
    this._ensurePerEngagementTables(sqlite)

    const entry = { db: sqlite, drizzle: wrapped, lastAccessed: Date.now() }
    this.engagementDbs.set(engagementId, entry)

    // Mark the engagement as migrated to per-engagement storage
    this.rootDb.update(engagements)
      .set({ storage_version: STORAGE_VERSION_PER_ENGAGEMENT, updated_at: Date.now() })
      .where(eq(engagements.id, engagementId))
      .run()

    // If this was a legacy engagement, migrate existing data from the root DB
    if (wasLegacy) {
      this._migrateLegacyEngagement(engagementId, true)
    }

    return entry
  }

  /**
   * Convert a plaintext per-engagement database (storage_version=2) to
   * encrypted format (storage_version=3) by encrypting the raw file
   * in-place with AES-256-GCM using the engagement's derived key.
   *
   * Called automatically on first access to a version-2 engagement
   * when EngageStore.encryptionEnabled is true. The original plaintext
   * file is read, encrypted, and atomically replaced.
   */
  private _migratePlaintextToEncrypted(engPath: string, masterKey: Buffer, engagementId: string): void {
    // First, checkpoint any WAL data into the main DB file so we capture ALL data
    // (not just what happens to be checkpointed). We open, checkpoint, then close.
    const BunSqliteDatabase = _loadBunSqlite()
    let tmpDb: InstanceType<BunSqliteDatabaseConstructor> | null = null
    try {
      tmpDb = new BunSqliteDatabase(engPath)
      tmpDb.exec("PRAGMA wal_checkpoint(TRUNCATE)")
    } catch { /* best-effort — file may be in use; proceed with readFileSync */ }
    if (tmpDb) {
      try { tmpDb.close() } catch { /* best-effort */ }
    }

    // Read the full plaintext SQLite file (now with WAL checkpointed)
    const plaintext = readFileSync(engPath)

    // Encrypt the raw file bytes using the engagement's derived key.
    // This produces the standard encrypted format:
    // [version:1][salt:16][iv:12][ciphertext...][authTag:16]
    const encrypted = EncryptionManager.encryptEngagementDb(plaintext, masterKey, engagementId)

    // Atomic write: write to temp, then rename over the original
    const tmpPath = engPath + ".encrypt-migrate"
    writeFileSync(tmpPath, encrypted, { mode: 0o600 })
    renameSync(tmpPath, engPath)

    // Clean up any SQLite WAL/SHM companion files left by the plaintext DB
    for (const suffix of ["-wal", "-shm"]) {
      try { rmSync(engPath + suffix, { force: true }) } catch { /* best-effort */ }
    }
  }

  /**
   * Migrate a legacy engagement's data from the root DB to its per-engagement DB.
   * Called automatically on the first write to a legacy engagement.
   */
  private _migrateLegacyEngagement(engagementId: string, force = false): void {
    const eng = this.getEngagement(engagementId)
    if (!force && (!eng || eng.storageVersion !== STORAGE_VERSION_LEGACY)) return

    const pe = this._ensureEngagementDb(engagementId)

    // A dual-DB root may not have the legacy tables (for example a fresh root
    // whose engagement was marked legacy, or an older partial schema). Only
    // query tables that exist in the root database.
    const rootTables = new Set(
      this._rootSqlite
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all()
        .map((row) => String((row as { name?: unknown }).name ?? "")),
    )
    const hasRoot = (name: string) => rootTables.has(name)

    // Migrate phases — use raw SQL to avoid type issues with cross-DB drizzle instances
    const phaseRows = hasRoot("phases")
      ? this.rootDb.select().from(phasesTable)
          .where(eq(phasesTable.engagement_id, engagementId))
          .all()
      : []
    for (const row of phaseRows) {
      try {
        pe.drizzle.insert(phasesTable).values(row as any).onConflictDoNothing().run()
      } catch (err) {
        console.warn(`[store] Migration: failed to insert phase ${row.id}:`, (err as Error).message)
      }
    }

    // Migrate findings
    const findingRows = hasRoot("findings")
      ? this.rootDb.select().from(findingsTable)
          .where(eq(findingsTable.engagement_id, engagementId))
          .all()
      : []
    for (const row of findingRows) {
      try {
        pe.drizzle.insert(findingsTable).values(row as any).onConflictDoNothing().run()
      } catch (err) {
        console.warn(`[store] Migration: failed to insert finding ${row.id}:`, (err as Error).message)
      }
    }

    // Migrate audit_log
    const auditRows = hasRoot("audit_log")
      ? this.rootDb.select().from(audit_log)
          .where(eq(audit_log.engagement_id, engagementId))
          .all()
      : []
    for (const row of auditRows) {
      try {
        pe.drizzle.insert(audit_log).values(row as any).onConflictDoNothing().run()
      } catch (err) {
        console.warn(`[store] Migration: failed to insert audit_log ${row.id}:`, (err as Error).message)
      }
    }

    // Migrate evidence_packages → artifacts
    for (const f of findingRows) {
      const pkgRows = hasRoot("evidence_packages")
        ? this.rootDb.select().from(evidence_packages)
            .where(eq(evidence_packages.finding_id, f.id))
            .all()
        : []
      for (const pkg of pkgRows) {
        try {
          pe.drizzle.insert(evidence_packages).values(pkg as any).onConflictDoNothing().run()
        } catch (err) {
          console.warn(`[store] Migration: failed to insert evidence_package ${pkg.id}:`, (err as Error).message)
        }
        const artRows = hasRoot("artifacts")
          ? this.rootDb.select().from(artifacts)
              .where(eq(artifacts.package_id, pkg.id))
              .all()
          : []
        for (const art of artRows) {
          try {
            pe.drizzle.insert(artifacts).values(art as any).onConflictDoNothing().run()
          } catch (err) {
            console.warn(`[store] Migration: failed to insert artifact ${art.id}:`, (err as Error).message)
          }
        }
      }
    }

    // Migrate workflow_snapshots
    const snapRows = hasRoot("workflow_snapshots")
      ? this.rootDb.select().from(workflow_snapshots)
          .where(eq(workflow_snapshots.engagement_id, engagementId))
          .all()
      : []
    for (const row of snapRows) {
      try {
        pe.drizzle.insert(workflow_snapshots).values(row as any).onConflictDoNothing().run()
      } catch (err) {
        console.warn(`[store] Migration: failed to insert workflow_snapshot ${row.id}:`, (err as Error).message)
      }
    }
  }

  /** Close and forget one cached per-engagement DB handle. */
  private _evictEngagementDb(engagementId: string): void {
    const entry = this.engagementDbs.get(engagementId)
    if (!entry) return
    if (entry.encryptedHandle) {
      try { entry.encryptedHandle.close() } catch { /* best-effort */ }
    } else {
      try { entry.db.close() } catch { /* already closed */ }
    }
    this.engagementDbs.delete(engagementId)
  }

  /**
   * Close per-engagement DB handles that haven't been accessed recently.
   * For encrypted handles, calls handle.close() which saves + encrypts
   * the database before closing.
   */
  private _closeStaleEngagementDbs(): void {
    const now = Date.now()
    for (const [id, entry] of this.engagementDbs) {
      if (now - entry.lastAccessed > EngagementStore.ENGAGEMENT_DB_TIMEOUT_MS) {      if (entry.encryptedHandle) {
        try { entry.encryptedHandle.close() } catch { /* best-effort */ }
      } else {
        try { entry.db.close() } catch { /* already closed */ }
      }
        this.engagementDbs.delete(id)
      }
    }
  }

  private _closeAllEngagementDbs(): void {
    for (const [, entry] of this.engagementDbs) {
      if (entry.encryptedHandle) {
        try { entry.encryptedHandle.close() } catch { /* best-effort */ }
      } else {
        try { entry.db.close() } catch { /* already closed */ }
      }
    }
    this.engagementDbs.clear()
  }

  /**
   * Register a process.on('exit') handler to ensure the root DB is cleanly
   * closed on process exit (blocker 41). The FinalizationRegistry is best-effort
   * and may never run for short-lived CLI processes.
   * Call this after constructing the EngagementStore.
   */
  registerExitHandler(): void {
    const handler = () => {
      try {
        this.close()
      } catch {
        // Best-effort on exit
      }
    }
    // Close only when the process is actually exiting. Closing on SIGINT/SIGTERM
    // raced the cooperative cancellation path: the CLI sets a stop flag and keeps
    // running to the phase boundary and final persistence, so a synchronous
    // close here left the runner writing to a closed SQLite handle
    // ("Cannot use a closed database", VulnBank 2026-12-17). The CLI's stop
    // handler records the outcome; this handler only cleans up at process exit.
    process.on("exit", handler)
  }

  // ── Table creation ──

  private  _ensureRootTables(): void {
    this._rootSqlite.exec(ROOT_TABLE_SQL)
    for (const stmt of ROOT_TOOL_EXECUTION_TABLE_SQL) {
      this._rootSqlite.exec(stmt)
    }
    this._rootSqlite.exec(REPAIR_TABLE_SQL)
    this._rootSqlite.exec(ORCHESTRATION_ROOT_SQL)
    // Migration: owner identity columns for dead-owner-only stale recovery.
    try { this._rootSqlite.exec("ALTER TABLE repair_records ADD COLUMN owner_pid INTEGER") } catch { /* exists */ }
    try { this._rootSqlite.exec("ALTER TABLE repair_records ADD COLUMN owner_host TEXT") } catch { /* exists */ }
    try { this._rootSqlite.exec("ALTER TABLE engagement_locks ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0") } catch { /* exists */ }
    // Phase 4.4.3: Add version column migration (safe to run on existing DBs)
    try {
      this._rootSqlite.exec(ADD_VERSION_COLUMN_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    // Migration: add storage_version column for Engagements created by older schema
    try {
      this._rootSqlite.exec(ADD_STORAGE_VERSION_COLUMN_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
  }

  private _ensurePerEngagementTables(sqlite: InstanceType<BunSqliteDatabaseConstructor>): void {
    for (const stmt of PER_ENGAGEMENT_TABLE_SQL) {
      sqlite.exec(stmt)
    }
    // Migration for engagement DBs created before `url` was persisted.
    try {
      sqlite.exec(ADD_FINDING_URL_COLUMN_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    // Migration for engagement DBs created before response evidence was kept.
    try {
      sqlite.exec(ADD_FINDING_RESPONSE_EVIDENCE_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    // Migration for engagement DBs created before the continuity id was kept.
    try {
      sqlite.exec(ADD_PHASE_CONTINUITY_COLUMN_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    // Migration: tasks created before completion contracts were persisted.
    try {
      sqlite.exec("ALTER TABLE assessment_tasks ADD COLUMN completion_contract TEXT")
    } catch {
      // Column already exists — safe to ignore
    }
    try { sqlite.exec("ALTER TABLE assessment_tasks ADD COLUMN target TEXT") } catch { /* exists */ }
    try { sqlite.exec("ALTER TABLE task_executions ADD COLUMN side_effecting INTEGER") } catch { /* exists */ }
    // Phase 12.2: verified evidence must survive a restart.
    try {
      sqlite.exec(ADD_FINDING_VERIFICATION_RESULT_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    try {
      sqlite.exec(ADD_FINDING_EVIDENCE_SQL)
    } catch {
      // Column already exists — safe to ignore
    }
    // Migration: tool_execution_log carries target/outcome/error so tool
    // activity can be audited without parsing the JSON payload.
    try { sqlite.exec("ALTER TABLE tool_execution_log ADD COLUMN target TEXT NOT NULL DEFAULT ''") } catch { /* exists */ }
    try { sqlite.exec("ALTER TABLE tool_execution_log ADD COLUMN outcome_class TEXT NOT NULL DEFAULT ''") } catch { /* exists */ }
    try { sqlite.exec("ALTER TABLE tool_execution_log ADD COLUMN error TEXT NOT NULL DEFAULT ''") } catch { /* exists */ }
  }

  private _seedCounters(): void {
    try {
      const engRows = this.rootDb.select({ id: engagements.id }).from(engagements).orderBy(desc(engagements.id)).limit(1).all()
      if (engRows.length > 0) {
        const parts = engRows[0].id.split("-")
        _engagementSeq = parseInt(parts[parts.length - 1], 36) + 1
      }
      // Seed counters from legacy audit_log (root DB)
      const audRows = this.rootDb.select({ id: audit_log.id }).from(audit_log).orderBy(desc(audit_log.id)).limit(1).all()
      if (audRows.length > 0) {
        const parts = audRows[0].id.split("-")
        _auditSeq = parseInt(parts[parts.length - 1], 36) + 1
      }
    } catch {
      // If tables don't exist yet, counters stay at 0 — harmless
    }
  }

  // ── Engagement CRUD (all root DB) ──

  createEngagement(target: string, workflow: string): EngagementState {
    const id = `ENG-${Date.now().toString(36)}-${(_engagementSeq++).toString(36)}`
    const now = Date.now()

    this.rootDb.insert(engagements).values({
      id, target, workflow,
      workflow_version: 1, status: "CREATED", schema_version: 1,
      storage_version: STORAGE_VERSION_PER_ENGAGEMENT,
      version: 1,
      created_at: now, updated_at: now,
    }).run()

    const result = this.getEngagement(id)
    if (!result) throw new Error(`Failed to create engagement ${id}: insert succeeded but read-back failed`)
    return result
  }

  getEngagement(id: string): EngagementState | null {
    const rows = this.rootDb.select().from(engagements).where(eq(engagements.id, id)).all()
    if (rows.length === 0) return null
    return toEngagementState(rows[0])
  }

  /** Phase 4.4.3: Engagements with this version require caller to pass the
   *  expected version. Throws on version mismatch. */
  private static _optimisticLockEnabled = true

  saveEngagement(engagement: EngagementState): void {
    const now = Date.now()
    const newVersion = engagement.version + 1

    // Build the update with optional optimistic locking
    const baseUpdate = this.rootDb.update(engagements)
      .set({
        target: engagement.target,
        workflow: engagement.workflow,
        workflow_version: engagement.workflowVersion,
        status: engagement.status,
        schema_version: engagement.schemaVersion,
        storage_version: engagement.storageVersion,
        version: newVersion,
        updated_at: now,
      })

    // Phase 4.4.3: Optimistic concurrency — only update if version matches
    const whereClause = EngagementStore._optimisticLockEnabled
      ? sql`${engagements.id} = ${engagement.id} AND ${engagements.version} = ${engagement.version}`
      : eq(engagements.id, engagement.id)

    const result = baseUpdate.where(whereClause).run()
    const changes = (result as any).changes ?? 0
    if (EngagementStore._optimisticLockEnabled && changes === 0) {
      throw new Error(
        `Optimistic lock conflict: engagement ${engagement.id} was modified by another process. ` +
        `Expected version ${engagement.version}. Reload and retry.`
      )
    }
  }

  updateStatus(id: string, status: EngagementStatus, options?: TransitionOptions): void {
    const eng = this.getEngagement(id)
    if (!eng) {
      throw new Error(`Engagement ${id} not found`)
    }
    // Validated lifecycle transition: a terminal engagement is not reopened and
    // an invalid status change is rejected before anything is written.
    const transition = validateEngagementTransition(eng.status, status, options)
    if (!transition.ok) {
      throw new Error(`Engagement ${id}: ${transition.reason}`)
    }
    const now = Date.now()
    const newVersion = eng.version + 1

    const baseUpdate = this.rootDb.update(engagements)
      .set({ status, version: newVersion, updated_at: now })

    const whereClause = EngagementStore._optimisticLockEnabled
      ? sql`${engagements.id} = ${id} AND ${engagements.version} = ${eng.version}`
      : eq(engagements.id, id)

    const result = baseUpdate.where(whereClause).run()
    const changes = (result as any).changes ?? 0
    if (EngagementStore._optimisticLockEnabled && changes === 0) {
      throw new Error(
        `Optimistic lock conflict: engagement ${id} was modified by another process. ` +
        `Expected version ${eng.version}. Reload and retry.`
      )
    }
    if (eng.status !== status) {
      try {
        this.appendAuditLog(
          id,
          "STATUS_TRANSITION",
          `${eng.status} -> ${status}${options?.reason ? ` (${options.reason})` : ""}`,
          { from: eng.status, to: status, reason: options?.reason ?? null },
        )
      } catch {
        // Audit is best-effort; the validated status write already succeeded.
      }
    }
  }

  listEngagements(): EngagementState[] {
    const rows = this.rootDb.select().from(engagements).orderBy(desc(engagements.created_at), desc(engagements.id)).all()
    return rows.map(toEngagementState)
  }

  /**
   * Close every engagement that is still open (CREATED/RUNNING/PAUSED).
   *
   * A TUI exit kills the process that owns the assessment, so no later status
   * write can happen. Marking these rows INTERRUPTED (resumable) in the same
   * cleanup keeps the dashboard from showing dead work as active, and never
   * rewrites a terminal outcome.
   * Returns the ids that were closed.
   */
  closeOpenEngagements(reason = "Argus exited before the assessment completed"): string[] {
    const open: ReadonlySet<string> = new Set(["CREATED", "RUNNING", "PAUSED"])
    const closed: string[] = []
    for (const eng of this.listEngagements()) {
      if (!open.has(eng.status)) continue
      try {
        this.updateStatus(eng.id, "INTERRUPTED")
        this.appendAuditLog(eng.id, "TUI_EXIT", reason)
        closed.push(eng.id)
      } catch {
        // Best-effort: a locked row must not block the rest of shutdown.
      }
    }
    return closed
  }

  /**
   * A run killed mid-planning (SIGKILL, OOM, box death) never reaches its own
   * status update, so the row lingers as RUNNING with zero phases — exactly
   * the silent-death signature. Reap those rows as INTERRUPTED (resumable)
   * instead of leaving them to read as active. A row counts as stale only
   * when it is RUNNING, older than `olderThanMs`, and has no phases recorded:
   * a long-running healthy assessment always has phases by then.
   * Returns the reaped engagement ids.
   */
  reapStaleRunning(olderThanMs = 30 * 60 * 1000): string[] {
    const reaped: string[] = []
    const cutoff = Date.now() - olderThanMs
    for (const eng of this.listEngagements()) {
      const touched = eng.updatedAt ? Date.parse(eng.updatedAt) : 0
      if (eng.status !== "RUNNING" || touched >= cutoff) continue
      let phaseCount = 0
      try {
        phaseCount = this.getPhases(eng.id).length
      } catch { continue }
      if (phaseCount > 0) continue
      try {
        this.updateStatus(eng.id, "INTERRUPTED")
        this.appendAuditLog(eng.id, "STALE_REAPED", `No phases and no heartbeat within ${Math.round(olderThanMs / 60000)}m; marked INTERRUPTED (resumable) instead of lingering as RUNNING`)
        reaped.push(eng.id)
      } catch { /* best-effort; a locked row stays for the next pass */ }
    }
    return reaped
  }

  // ── Phases (per-engagement DB with fallback) ──

  savePhases(id: string, records: PhaseRecord[], options?: TransitionOptions): void {
    const pe = this._ensureEngagementDb(id)
    const existing = new Map((this.getPhases(id) ?? []).map((p) => [p.id, p]))
    for (const record of records) {
      const previous = existing.get(record.id)
      if (!previous) continue
      const transition = validatePhaseTransition(previous.status, record.status, options)
      if (!transition.ok) {
        throw new Error(`Phase ${record.id}: ${transition.reason}`)
      }
    }
    pe.drizzle.transaction((tx) => {
      for (const record of records) {
        tx.insert(phasesTable).values({
          id: record.id, engagement_id: id, name: record.name, status: record.status,
          capabilities: record.capabilities, execution_mode: record.executionMode,
          started_at: record.startedAt ? new Date(record.startedAt).getTime() : null,
          completed_at: record.completedAt ? new Date(record.completedAt).getTime() : null,
          error: record.error ?? null, replan_cycle: record.replanCycle ? 1 : 0,
          continuity_id: record.continuityId ?? null,
        }).onConflictDoUpdate({
          target: phasesTable.id,
          set: {
            name: record.name,
            status: record.status,
            capabilities: record.capabilities,
            execution_mode: record.executionMode,
            started_at: record.startedAt ? new Date(record.startedAt).getTime() : null,
            completed_at: record.completedAt ? new Date(record.completedAt).getTime() : null,
            error: record.error ?? null,
            replan_cycle: record.replanCycle ? 1 : 0,
            continuity_id: record.continuityId ?? null,
          },
        }).run()
      }
    })
  }

  savePhase(engagementId: string, record: PhaseRecord, options?: TransitionOptions): void {
    const pe = this._ensureEngagementDb(engagementId)
    const rows = pe.drizzle.select().from(phasesTable)
      .where(eq(phasesTable.id, record.id))
      .all()
    const previous = rows.length > 0 ? (rows[0].status as PhaseStatus) : null
    if (previous) {
      const transition = validatePhaseTransition(previous, record.status, options)
      if (!transition.ok) {
        throw new Error(`Phase ${record.id}: ${transition.reason}`)
      }
    }
    pe.drizzle.insert(phasesTable).values({
      id: record.id, engagement_id: engagementId, name: record.name, status: record.status,
      capabilities: record.capabilities, execution_mode: record.executionMode,
      started_at: record.startedAt ? new Date(record.startedAt).getTime() : null,
      completed_at: record.completedAt ? new Date(record.completedAt).getTime() : null,
      error: record.error ?? null, replan_cycle: record.replanCycle ? 1 : 0,
      continuity_id: record.continuityId ?? null,
    }).onConflictDoUpdate({
      target: phasesTable.id,
      set: {
        name: record.name,
        status: record.status,
        capabilities: record.capabilities,
        execution_mode: record.executionMode,
        started_at: record.startedAt ? new Date(record.startedAt).getTime() : null,
        completed_at: record.completedAt ? new Date(record.completedAt).getTime() : null,
        error: record.error ?? null,
        replan_cycle: record.replanCycle ? 1 : 0,
        continuity_id: record.continuityId ?? null,
      },
    }).run()
    if (previous && previous !== record.status) {
      try {
        this.appendAuditLog(
          engagementId,
          "PHASE_TRANSITION",
          `${record.name}: ${previous} -> ${record.status}${options?.reason ? ` (${options.reason})` : ""}`,
          { phaseId: record.id, from: previous, to: record.status, reason: options?.reason ?? null },
        )
      } catch {
        // Audit is best-effort; the validated phase write already succeeded.
      }
    }
  }

  // ── Checkpoints (Stage 6.2) ──

  saveCheckpoint(checkpoint: EngagementCheckpoint): void {
    const pe = this._ensureEngagementDb(checkpoint.engagementId)
    pe.drizzle.insert(engagementCheckpointsTable).values({
      id: `CHK-${Date.now().toString(36)}-${(_checkpointSeq++).toString(36)}`,
      engagement_id: checkpoint.engagementId,
      created_at: Date.now(),
      payload: checkpoint as unknown as Record<string, unknown>,
    }).run()
  }

  getLatestCheckpoint(engagementId: string): EngagementCheckpoint | null {
    const pe = this._getEngagementDb(engagementId)
    if (!pe) return null
    const rows = pe.drizzle.select().from(engagementCheckpointsTable)
      .where(eq(engagementCheckpointsTable.engagement_id, engagementId))
      .orderBy(
        desc(engagementCheckpointsTable.created_at),
        desc(engagementCheckpointsTable.id),
      )
      .limit(1)
      .all()
    if (rows.length === 0) return null
    return rows[0].payload as unknown as EngagementCheckpoint
  }

  getPhases(id: string): PhaseRecord[] {
    // Try per-engagement DB first
    const pe = this._getEngagementDb(id)
    if (pe) {
      const rows = pe.drizzle.select().from(phasesTable)
        .where(eq(phasesTable.engagement_id, id))
        .orderBy(asc(phasesTable.id))
        .all()
      return rows.map(toPhaseRecord)
    }

    // Fallback to root DB (legacy data). May not have phases table.
    try {
      const rows = this.rootDb.select().from(phasesTable)
        .where(eq(phasesTable.engagement_id, id))
        .orderBy(asc(phasesTable.id))
        .all()
      return rows.map(toPhaseRecord)
    } catch { return [] }
  }

  // ── Findings (per-engagement DB with fallback) ──

  saveFindings(engagementId: string, records: NormalizedFinding[]): void {
    // The same problem found by two tools is one finding, and inventory noise
    // is collapsed before anything is written, so a crawl of 782 URLs costs
    // one row instead of 782.
    records = rollupInventoryFindings(mergeDuplicateFindings(records))
    const pe = this._ensureEngagementDb(engagementId)
    // An finding nobody can attribute cannot be reproduced or defended, and it
    // used to reach the report as an anonymous LOW. Refuse it here rather than
    // storing it, and leave a trail so the missing attribution gets fixed at
    // its emission site instead of silently reappearing.
    const unattributed = records.filter((record) => !(record.tool ?? "").trim())
    if (unattributed.length > 0) {
      const titles = unattributed.slice(0, 5).map((record) => record.title).join(", ")
      console.warn(
        `[Argus] Refused ${unattributed.length} finding(s) with no tool attribution: ${titles}`,
      )
      try {
        this.appendAuditLog(
          engagementId,
          "FINDING_WITHOUT_TOOL",
          `Refused ${unattributed.length} unattributed finding(s): ${titles}`,
        )
      } catch { /* audit is best-effort; the refusal is the contract */ }
      records = records.filter((record) => (record.tool ?? "").trim())
      if (records.length === 0) return
    }
    pe.drizzle.transaction((tx) => {
      // Duplicates can arrive in different phases (web_scanner in vuln_scan,
      // browser_security_operator later), so the earlier row has to be found
      // in storage, not only in this batch.
      const storedByProblem = new Map<string, { id: string; severity: number }>()
      const storedRows = tx
        .select()
        .from(findingsTable)
        .where(eq(findingsTable.engagement_id, engagementId))
        .all()
      for (const stored of storedRows) {
        const normalized = toNormalizedFinding(stored)
        const problem = duplicateRootCauseProblem(normalized)
        if (!problem) continue
        const host = hostFromFinding(normalized)
        if (!storedByProblem.has(`${problem}::${host || "*"}`)) {
          storedByProblem.set(`${problem}::${host || "*"}`, { id: stored.id, severity: stored.severity })
        }
        if (!storedByProblem.has(`${problem}::*`)) {
          storedByProblem.set(`${problem}::*`, { id: stored.id, severity: stored.severity })
        }
      }

      // Identity index, built once per save. This replaces a SELECT per record:
      // the recon phase of ENG-mx4emgog-27 fed 27,132 observations through the
      // per-record query in 15s, and 25s on the next save once the table had
      // rows to scan — a cost every phase boundary paid again. Same semantics,
      // one pass over the stored rows.
      const byIdentity = new Map<string, { id: string; severity: number }>()
      const identityKey = (title: string, tool: string, url: string | null | undefined): string =>
        `${title}\u0000${tool}\u0000${url === undefined || url === null ? "\u0000null" : url}`
      for (const stored of storedRows) {
        byIdentity.set(identityKey(stored.title, stored.tool ?? "", stored.url), {
          id: stored.id,
          severity: stored.severity,
        })
      }

      // Collapse the batch by identity before touching the database. A crawl
      // hands the same endpoint in thousands of times; writing each one as an
      // upsert was 9.5s of the 10s this save took for 27,132 observations that
      // resolved to 18 rows. Last write wins per identity, which is exactly what
      // the per-record upsert did.
      const batch = new Map<string, (typeof records)[number]>()
      for (const record of records) {
        batch.set(identityKey(record.title, record.tool ?? "", record.url), record)
      }

      for (const record of batch.values()) {
        // The same thing found twice is one finding. recon crawls a page and
        // api_discovery crawls it again, and each phase hands its finding in
        // with a fresh id, so the report used to list "Endpoint: /x.jsp" twice.
        // Identity is what was found where by which tool, not the id.
        const existing = byIdentity.get(
          identityKey(record.title, record.tool ?? "", record.url),
        )
        // Same problem already stored under a different title or tool?
        let merged: { id: string; severity: number } | undefined
        if (!existing) {
          const problem = duplicateRootCauseProblem(record)
          if (problem) {
            const host = hostFromFinding(record)
            merged =
              storedByProblem.get(`${problem}::${host || "*"}`) ??
              (host ? storedByProblem.get(`${problem}::*`) : undefined)
          }
        }
        const target = existing
          ? { ...record, id: existing.id }
          : merged
            ? { ...record, id: merged.id, severity: Math.max(record.severity, merged.severity) }
            : record
        const row = toFindingRow(target, engagementId)
        const { id, engagement_id, ...updateFields } = row
        tx.insert(findingsTable).values(row).onConflictDoUpdate({
          target: findingsTable.id,
          set: updateFields,
        }).run()
        // Register what this record now owns so a duplicate later in the same
        // batch resolves to the same row instead of inserting a second one.
        byIdentity.set(identityKey(row.title, row.tool ?? "", row.url), {
          id: row.id,
          severity: row.severity,
        })
      }
    })
  }

  getFinding(id: string): NormalizedFinding | null {
    // 1. Search cached per-engagement DBs (fast path)
    for (const [, entry] of this.engagementDbs) {
      const rows = entry.drizzle.select().from(findingsTable).where(eq(findingsTable.id, id)).all()
      if (rows.length > 0) return toNormalizedFinding(rows[0])
    }

    // 2. Fallback to root DB (legacy data). Wrap in try-catch because the
    //    root DB may not have a findings table (per-engagement storage only).
    try {
      const rootRows = this.rootDb.select().from(findingsTable).where(eq(findingsTable.id, id)).all()
      if (rootRows.length > 0) return toNormalizedFinding(rootRows[0])
    } catch { /* table may not exist — not a legacy engagement */ }

    // 3. Scan uncached per-engagement DBs (storage_version >= 2)
    const allEngs = this.listEngagements()
    for (const eng of allEngs) {
      if (eng.storageVersion >= STORAGE_VERSION_PER_ENGAGEMENT) {
        const pe = this._getEngagementDb(eng.id)
        if (pe) {
          const rows = pe.drizzle.select().from(findingsTable).where(eq(findingsTable.id, id)).all()
          if (rows.length > 0) return toNormalizedFinding(rows[0])
        }
      }
    }

    return null
  }

  getFindingEngagementId(findingId: string): string | null {
    // 1. Search cached per-engagement DBs first (fast path)
    for (const [, entry] of this.engagementDbs) {
      const rows = entry.drizzle
        .select({ engagement_id: findingsTable.engagement_id })
        .from(findingsTable)
        .where(eq(findingsTable.id, findingId))
        .all()
      if (rows.length > 0) return rows[0].engagement_id
    }

    // 2. Search root DB (legacy data). Wrap in try-catch because the
    //    root DB may not have a findings table (per-engagement storage only).
    try {
      const rootRows = this.rootDb
        .select({ engagement_id: findingsTable.engagement_id })
        .from(findingsTable)
        .where(eq(findingsTable.id, findingId))
        .all()
      if (rootRows.length > 0) return rootRows[0].engagement_id
    } catch { /* table may not exist — not a legacy engagement */ }

    // 3. Scan all per-engagement DBs for uncached findings
    //    (engagement has storage_version >= 2 but DB not yet opened)
    const allEngs = this.listEngagements()
    for (const eng of allEngs) {
      if (eng.storageVersion >= STORAGE_VERSION_PER_ENGAGEMENT) {
        const pe = this._getEngagementDb(eng.id)
        if (pe) {
          const rows = pe.drizzle
            .select({ engagement_id: findingsTable.engagement_id })
            .from(findingsTable)
            .where(eq(findingsTable.id, findingId))
            .all()
          if (rows.length > 0) return rows[0].engagement_id
        }
      }
    }

    return null
  }

  getFindings(engagementId: string): NormalizedFinding[] {
    // Try per-engagement DB first
    const pe = this._getEngagementDb(engagementId)
    if (pe) {
      const rows = pe.drizzle.select().from(findingsTable)
        .where(eq(findingsTable.engagement_id, engagementId))
        .orderBy(desc(findingsTable.severity))
        .all()
      return rows.map(toNormalizedFinding)
    }

    // Fallback to root DB (legacy data). May not have findings table.
    try {
      const rows = this.rootDb.select().from(findingsTable)
        .where(eq(findingsTable.engagement_id, engagementId))
        .orderBy(desc(findingsTable.severity))
        .all()
      return rows.map(toNormalizedFinding)
    } catch { return [] }
  }

  getFindingCountsByEngagementIds(ids: string[]): Map<string, { total: number; critical: number; confirmed: number }> {
    if (ids.length === 0) return new Map()

    const result = new Map<string, { total: number; critical: number; confirmed: number }>()

    // For each engagement, try per-engagement DB first, then root DB
    for (const id of ids) {
      let rows: Array<{ engagementId: string; total: number; critical: number; confirmed: number }> = []

      // Try per-engagement DB
      const pe = this._getEngagementDb(id)
      if (pe) {
        rows = pe.drizzle
          .select({
            engagementId: sql<string>`${id}`.as("engagementId"),
            total: sql<number>`count(*)`.as("total"),
            critical: sql<number>`sum(case when ${findingsTable.severity} >= 4 then 1 else 0 end)`.as("critical"),
            confirmed: sql<number>`sum(case when ${findingsTable.status} in ('CONFIRMED', 'FINALIZED') then 1 else 0 end)`.as("confirmed"),
          })
          .from(findingsTable)
          .where(eq(findingsTable.engagement_id, id))
          .groupBy(findingsTable.engagement_id)
          .all()
      } else {
        // Root DB fallback — may not have findings table
        try {
          rows = this.rootDb
            .select({
              engagementId: findingsTable.engagement_id,
              total: sql<number>`count(*)`.as("total"),
              critical: sql<number>`sum(case when ${findingsTable.severity} >= 4 then 1 else 0 end)`.as("critical"),
              confirmed: sql<number>`sum(case when ${findingsTable.status} in ('CONFIRMED', 'FINALIZED') then 1 else 0 end)`.as("confirmed"),
            })
            .from(findingsTable)
            .where(eq(findingsTable.engagement_id, id))
            .groupBy(findingsTable.engagement_id)
            .all()
        } catch { /* root DB may not have findings table */ }
      }

      if (rows.length > 0) {
        result.set(id, { total: rows[0].total, critical: rows[0].critical, confirmed: rows[0].confirmed })
      }
    }

    return result
  }

  // ── Audit log (per-engagement DB with fallback) ──

  appendAuditLog(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void {
    const pe = this._ensureEngagementDb(engagementId)
    const now = Date.now()
    pe.drizzle.insert(audit_log).values({
      id: `aud-${now.toString(36)}-${(_auditSeq++).toString(36)}`,
      engagement_id: engagementId,
      event_type: eventType,
      message,
      metadata: metadata ?? {},
      created_at: now,
    }).run()
  }

  getAuditLog(engagementId: string): Array<{ id: string; eventType: string; message: string; metadata: Record<string, unknown>; createdAt: number }> {
    const pe = this._getEngagementDb(engagementId)
    if (pe) {
      const rows = pe.drizzle.select().from(audit_log)
        .where(eq(audit_log.engagement_id, engagementId))
        .orderBy(desc(audit_log.created_at), desc(audit_log.id))
        .all()
      return rows.map((r) => ({
        id: r.id,
        eventType: r.event_type,
        message: r.message,
        metadata: (r.metadata ?? {}) as Record<string, unknown>,
        createdAt: r.created_at,
      }))
    }

    // Fallback to root DB (legacy data). May not have audit_log table.
    try {
      const rows = this.rootDb.select().from(audit_log)
        .where(eq(audit_log.engagement_id, engagementId))
        .orderBy(desc(audit_log.created_at), desc(audit_log.id))
        .all()
      return rows.map((r) => ({
        id: r.id,
        eventType: r.event_type,
        message: r.message,
        metadata: (r.metadata ?? {}) as Record<string, unknown>,
        createdAt: r.created_at,
      }))
    } catch { return [] }
  }

  // ── Tool execution log (per-engagement DB with fallback) ──

  recordToolExecution(entry: {
    engagementId: string
    toolName: string
    targetType?: string
    capability?: string
    succeeded: boolean
    durationMs?: number
    target?: string
    outcomeClass?: string
    error?: string
  }): void {
    if (!entry.engagementId || !entry.toolName) return
    const pe = this._ensureEngagementDb(entry.engagementId)
    const now = Date.now()
    const row = {
      id: `texec-${now.toString(36)}-${(_toolExecSeq++).toString(36)}`,
      engagement_id: entry.engagementId,
      tool_name: entry.toolName.slice(0, 200),
      target_type: (entry.targetType ?? "unknown").slice(0, 100),
      capability: (entry.capability ?? "").slice(0, 100),
      succeeded: Boolean(entry.succeeded),
      duration_ms: Math.max(0, Math.round(entry.durationMs ?? 0)),
      target: (entry.target ?? "").slice(0, 500),
      outcome_class: (entry.outcomeClass ?? "").slice(0, 100),
      error: (entry.error ?? "").slice(0, 1000),
      created_at: now,
    }
    pe.drizzle.insert(tool_execution_log).values(row).run()
    // Root-DB copy for the Gate-1 spine contract (M5) and host-level reads.
    this.rootDb.insert(tool_execution_log).values(row).run()
  }

  listToolExecutions(
    engagementId: string,
    options?: { limit?: number; toolName?: string },
  ): Array<{
    id: string
    engagementId: string
    toolName: string
    targetType: string
    capability: string
    succeeded: boolean
    durationMs: number
    target: string
    outcomeClass: string
    error: string
    createdAt: number
  }> {
    const rawLimit = options?.limit ?? 200
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 2000) : 200
    const toolName = options?.toolName?.trim()
    type ToolExecRow = {
      id: string
      engagementId: string
      toolName: string
      targetType: string
      capability: string
      succeeded: boolean
      durationMs: number
      target: string
      outcomeClass: string
      error: string
      createdAt: number
    }
    const read = (db: any): ToolExecRow[] => {
      const base = db.select().from(tool_execution_log)
      const filtered = toolName
        ? base.where(and(eq(tool_execution_log.engagement_id, engagementId), eq(tool_execution_log.tool_name, toolName)))
        : base.where(eq(tool_execution_log.engagement_id, engagementId))
      const rows = filtered.orderBy(desc(tool_execution_log.created_at), desc(tool_execution_log.id)).limit(limit).all()
      return rows.map((r: any) => ({
        id: r.id,
        engagementId: r.engagement_id,
        toolName: r.tool_name,
        targetType: r.target_type,
        capability: r.capability,
        succeeded: Boolean(r.succeeded),
        durationMs: r.duration_ms,
        target: r.target ?? "",
        outcomeClass: r.outcome_class ?? "",
        error: r.error ?? "",
        createdAt: r.created_at,
      }))
    }
    const pe = this._getEngagementDb(engagementId)
    if (pe) {
      try { return read(pe.drizzle as any) } catch { return [] }
    }
    try {
      return read(this.rootDb as any)
    } catch {
      return []
    }
  }

  // ── Evidence (per-engagement DB with fallback) ──

  saveEvidencePackage(id: string, findingId: string, packageHash: string): void {
    // Find which engagement this finding belongs to
    const engId = this.getFindingEngagementId(findingId)
    if (!engId) throw new Error(`Cannot save evidence: finding ${findingId} not found`)
    const pe = this._ensureEngagementDb(engId)
    pe.drizzle.insert(evidence_packages).values({
      id,
      finding_id: findingId,
      package_hash: packageHash,
      created_at: Date.now(),
    }).onConflictDoUpdate({
      target: evidence_packages.id,
      set: {
        finding_id: findingId,
        package_hash: packageHash,
        created_at: Date.now(),
      },
    }).run()
  }

  getEvidencePackages(findingId: string): Array<{ id: string; packageHash: string; createdAt: number }> {
    // Search per-engagement DBs first
    for (const [, entry] of this.engagementDbs) {
      const rows = entry.drizzle.select().from(evidence_packages)
        .where(eq(evidence_packages.finding_id, findingId))
        .all()
      if (rows.length > 0) {
        return rows.map((r) => ({ id: r.id, packageHash: r.package_hash, createdAt: r.created_at }))
      }
    }

    // Fallback to root DB. May not have evidence_packages table.
    try {
      const rows = this.rootDb.select().from(evidence_packages)
        .where(eq(evidence_packages.finding_id, findingId))
        .all()
      return rows.map((r) => ({ id: r.id, packageHash: r.package_hash, createdAt: r.created_at }))
    } catch { return [] }
  }

  getEvidenceByEngagement(engagementId: string): Array<{
    findingId: string
    findingTitle: string
    packages: Array<{
      id: string
      packageHash: string
      createdAt: number
      artifacts: Array<{ id: string; path: string; type: string; sizeBytes: number }>
    }>
  }> {
    const pe = this._getEngagementDb(engagementId)
    const db = pe?.drizzle ?? this.rootDb

    // Wrap in try-catch — root DB may not have these tables
    try {
      const findings = db.select({
        id: findingsTable.id,
        title: findingsTable.title,
      }).from(findingsTable)
        .where(eq(findingsTable.engagement_id, engagementId))
        .all()

      if (findings.length === 0) return []

      const findingIds = findings.map((f) => f.id)
      const allPackages = db.select()
        .from(evidence_packages)
        .where(EngagementStore._inClause(evidence_packages.finding_id, findingIds))
        .all()

      const packageIds = allPackages.map((p) => p.id)
      const allArtifacts = packageIds.length > 0
        ? db.select()
          .from(artifacts)
          .where(EngagementStore._inClause(artifacts.package_id, packageIds))
          .all()
        : []

      const artifactsByPackageId = new Map<string, Array<{ id: string; path: string; type: string; sizeBytes: number }>>()
      for (const art of allArtifacts) {
        const list = artifactsByPackageId.get(art.package_id) ?? []
        list.push({ id: art.id, path: art.path, type: art.type, sizeBytes: art.size_bytes })
        artifactsByPackageId.set(art.package_id, list)
      }

      const packagesByFindingId = new Map<string, Array<{
        id: string; packageHash: string; createdAt: number
        artifacts: Array<{ id: string; path: string; type: string; sizeBytes: number }>
      }>>()
      for (const pkg of allPackages) {
        const list = packagesByFindingId.get(pkg.finding_id) ?? []
        list.push({
          id: pkg.id,
          packageHash: pkg.package_hash,
          createdAt: pkg.created_at,
          artifacts: artifactsByPackageId.get(pkg.id) ?? [],
        })
        packagesByFindingId.set(pkg.finding_id, list)
      }

      return findings.map((f) => ({
        findingId: f.id,
        findingTitle: f.title,
        packages: packagesByFindingId.get(f.id) ?? [],
      }))
    } catch { return [] }
  }

  private static _inClause(column: SQL | AnyColumn, values: string[]): SQL {
    if (values.length === 0) return sql`1 = 0`
    return inArray(column as SQLWrapper, values)
  }

  // ── Artifacts (per-engagement DB) ──

  saveArtifact(id: string, packageId: string, path: string, sha256: string, sizeBytes: number, type: string): void {
    // Find which engagement via the evidence package by checking all DBs
    const engId = this._findEngagementByPackage(packageId)
    if (engId) {
      // Ensure we write to the per-engagement DB (creates it if needed)
      const pe = this._ensureEngagementDb(engId)
      pe.drizzle.insert(artifacts).values({
        id, package_id: packageId, path, sha256,
        size_bytes: sizeBytes, type,
      }).onConflictDoUpdate({
        target: artifacts.id,
        set: { package_id: packageId, path, sha256, size_bytes: sizeBytes, type },
      }).run()
      return
    }

    // Fallback to root DB (legacy data). May not have artifacts table.
    try {
      this.rootDb.insert(artifacts).values({
        id, package_id: packageId, path, sha256,
        size_bytes: sizeBytes, type,
      }).onConflictDoUpdate({
        target: artifacts.id,
        set: { package_id: packageId, path, sha256, size_bytes: sizeBytes, type },
      }).run()
    } catch { /* root DB may not have artifacts table */ }
  }

  /**
   * Find which engagement a package belongs to by searching all DBs.
   * Checks cached per-engagement DBs first, then root DB, then uncached
   * per-engagement DBs.
   */
  private  _findEngagementByPackage(packageId: string): string | null {
    // 1. Check cached per-engagement DBs
    for (const [engId, entry] of this.engagementDbs) {
      const pkgRows = entry.drizzle
        .select({ finding_id: evidence_packages.finding_id })
        .from(evidence_packages)
        .where(eq(evidence_packages.id, packageId))
        .all()
      if (pkgRows.length > 0) return engId
    }

    // 2. Check root DB (legacy data). Wrap in try-catch because the
    //    root DB may not have evidence_packages/findings tables.
    try {
      const rootPkgRows = this.rootDb
        .select({ finding_id: evidence_packages.finding_id })
        .from(evidence_packages)
        .where(eq(evidence_packages.id, packageId))
        .all()
      if (rootPkgRows.length > 0) {
        const finding = this.rootDb
          .select({ engagement_id: findingsTable.engagement_id })
          .from(findingsTable)
          .where(eq(findingsTable.id, rootPkgRows[0].finding_id))
          .all()
        if (finding.length > 0) return finding[0].engagement_id
      }
    } catch { /* tables may not exist — not a legacy engagement */ }

    // 3. Check uncached per-engagement DBs
    const allEngs = this.listEngagements()
    for (const eng of allEngs) {
      if (eng.storageVersion >= STORAGE_VERSION_PER_ENGAGEMENT) {
        const pe = this._getEngagementDb(eng.id)
        if (pe) {
          const pkgRows = pe.drizzle
            .select({ finding_id: evidence_packages.finding_id })
            .from(evidence_packages)
            .where(eq(evidence_packages.id, packageId))
            .all()
          if (pkgRows.length > 0) {
            this.engagementDbs.get(eng.id)!.lastAccessed = Date.now()
            return eng.id
          }
        }
      }
    }

    return null
  }

  getArtifacts(packageId: string): Array<{ id: string; path: string; sha256: string; sizeBytes: number; type: string }> {
    for (const [, entry] of this.engagementDbs) {
      const rows = entry.drizzle.select().from(artifacts)
        .where(eq(artifacts.package_id, packageId))
        .all()
      if (rows.length > 0) {
        return rows.map((r) => ({ id: r.id, path: r.path, sha256: r.sha256, sizeBytes: r.size_bytes, type: r.type }))
      }
    }

    // Fallback to root DB. May not have artifacts table.
    try {
      const rows = this.rootDb.select().from(artifacts)
        .where(eq(artifacts.package_id, packageId))
        .all()
      return rows.map((r) => ({ id: r.id, path: r.path, sha256: r.sha256, sizeBytes: r.size_bytes, type: r.type }))
    } catch { return [] }
  }

  getEvidenceCountsByEngagement(engagementId: string): Record<string, number> {
    const pe = this._getEngagementDb(engagementId)
    const db = pe?.drizzle ?? this.rootDb

    let rows: Array<{ findingId: string; count: number }>
    try {
      rows = db
        .select({
          findingId: findingsTable.id,
          count: sql<number>`count(${artifacts.id})`.as("artifact_count"),
        })
        .from(findingsTable)
        .leftJoin(evidence_packages, eq(evidence_packages.finding_id, findingsTable.id))
        .leftJoin(artifacts, eq(artifacts.package_id, evidence_packages.id))
        .where(eq(findingsTable.engagement_id, engagementId))
        .groupBy(findingsTable.id)
        .all()
    } catch { return {} }
    const result: Record<string, number> = {}
    for (const row of rows) {
      result[row.findingId] = row.count
    }
    return result
  }

  // ── Extracted credentials (per-engagement DB) ──

  saveExtractedCredentials(engagementId: string, credentials: Array<{
    id: string
    credentialType: string
    value: string
    sourceFindingType: string
    sourceEndpoint: string
    confidence: number
  }>): void {
    const pe = this._ensureEngagementDb(engagementId)
    pe.drizzle.transaction((tx) => {
      for (const cred of credentials) {
        tx.insert(extracted_credentials).values({
          id: cred.id,
          engagement_id: engagementId,
          credential_type: cred.credentialType,
          value: cred.value,
          source_finding_type: cred.sourceFindingType,
          source_endpoint: cred.sourceEndpoint,
          confidence: cred.confidence,
          replayed: false,
          created_at: Date.now(),
        }).onConflictDoNothing().run()
      }
    })
  }

  markCredentialReplayed(engagementId: string, credentialId: string, target: string, success: boolean): void {
    const pe = this._getEngagementDb(engagementId)
    if (pe) {
      pe.drizzle.update(extracted_credentials)
        .set({
          replayed: true,
          replay_target: target,
          replay_success: success,
        })
        .where(
          eq(extracted_credentials.id, credentialId)
        )
        .run()
    }
  }

  getExtractedCredentials(engagementId: string): Array<{
    id: string
    credentialType: string
    value: string
    sourceFindingType: string
    sourceEndpoint: string
    confidence: number
    replayed: boolean
    replayTarget: string | null
    replaySuccess: boolean | null
    createdAt: number
  }> {
    const pe = this._getEngagementDb(engagementId)
    if (pe) {
      const rows = pe.drizzle.select().from(extracted_credentials)
        .where(eq(extracted_credentials.engagement_id, engagementId))
        .orderBy(desc(extracted_credentials.confidence))
        .all()
      return rows.map((r) => ({
        id: r.id,
        credentialType: r.credential_type,
        value: r.value,
        sourceFindingType: r.source_finding_type,
        sourceEndpoint: r.source_endpoint,
        confidence: r.confidence,
        replayed: r.replayed,
        replayTarget: r.replay_target,
        replaySuccess: r.replay_success,
        createdAt: r.created_at,
      }))
    }
    return []
  }

  // ── Engagement detail ──

  getEngagementDetail(engagementId: string): {
    engagement: EngagementState
    findings: NormalizedFinding[]
    evidence: ReturnType<IEngagementStore["getEvidenceByEngagement"]>
    auditLog: ReturnType<IEngagementStore["getAuditLog"]>
  } | null {
    const eng = this.getEngagement(engagementId)
    if (!eng) return null
    return {
      engagement: eng,
      findings: this.getFindings(engagementId),
      evidence: this.getEvidenceByEngagement(engagementId),
      auditLog: this.getAuditLog(engagementId),
    }
  }

  // ── Workflow snapshots (per-engagement DB with fallback) ──

  saveWorkflowSnapshot(id: string, engagementId: string, workflowName: string, workflowVersion: number, workflowYaml: string): void {
    const pe = this._ensureEngagementDb(engagementId)
    pe.drizzle.insert(workflow_snapshots).values({
      id,
      engagement_id: engagementId,
      workflow_name: workflowName,
      workflow_version: workflowVersion,
      workflow_yaml: workflowYaml,
      created_at: Date.now(),
    }).run()
  }

  getWorkflowSnapshots(engagementId: string): Array<{ id: string; workflowName: string; workflowVersion: number; workflowYaml: string; createdAt: number }> {
    const pe = this._getEngagementDb(engagementId)
    const db = pe?.drizzle ?? this.rootDb
    try {
      const rows = db.select().from(workflow_snapshots)
        .where(eq(workflow_snapshots.engagement_id, engagementId))
        .all()
      return rows.map((r) => ({
        id: r.id,
        workflowName: r.workflow_name,
        workflowVersion: r.workflow_version,
        workflowYaml: r.workflow_yaml,
        createdAt: r.created_at,
      }))
    } catch { return [] }
  }

  // ── Finding analysis (per-engagement DB with fallback) ──

  saveFindingAnalysis(analysis: FindingAnalysis): void {
    const finding = this.getFinding(analysis.findingId)
    if (!finding) throw new Error(`Cannot save analysis: finding ${analysis.findingId} not found`)
    const engId = this.getFindingEngagementId(analysis.findingId)
    if (!engId) throw new Error(`Cannot save analysis: finding ${analysis.findingId} has no engagement`)
    const pe = this._ensureEngagementDb(engId)
    pe.drizzle.insert(finding_analysis).values({
      finding_id: analysis.findingId,
      explanation: analysis.explanation,
      impact: JSON.stringify(analysis.impact),
      remediation: JSON.stringify(analysis.remediation),
      refs: analysis.references ? JSON.stringify(analysis.references) : null,
      model: analysis.model,
      generated_at: analysis.generatedAt,
      finding_updated_at: analysis.findingUpdatedAt,
    }).onConflictDoUpdate({
      target: finding_analysis.finding_id,
      set: {
        explanation: analysis.explanation,
        impact: JSON.stringify(analysis.impact),
        remediation: JSON.stringify(analysis.remediation),
        refs: analysis.references ? JSON.stringify(analysis.references) : null,
        model: analysis.model,
        generated_at: analysis.generatedAt,
        finding_updated_at: analysis.findingUpdatedAt,
      },
    }).run()
  }

  getFindingAnalysis(findingId: string): FindingAnalysis | null {
    for (const [, entry] of this.engagementDbs) {
      const rows = entry.drizzle.select().from(finding_analysis)
        .where(eq(finding_analysis.finding_id, findingId))
        .all()
      if (rows.length > 0) return this._parseAnalysisRow(rows[0])
    }

    // Fallback to root DB (legacy data). May not have finding_analysis table.
    try {
      const rows = this.rootDb.select().from(finding_analysis)
        .where(eq(finding_analysis.finding_id, findingId))
        .all()
      if (rows.length === 0) return null
      return this._parseAnalysisRow(rows[0])
    } catch { return null }
  }

  private _parseAnalysisRow(row: typeof finding_analysis.$inferSelect): FindingAnalysis | null {
    try {
      return {
        findingId: row.finding_id,
        explanation: row.explanation,
        impact: JSON.parse(row.impact),
        remediation: JSON.parse(row.remediation),
        references: row.refs ? JSON.parse(row.refs) : undefined,
        model: row.model,
        generatedAt: row.generated_at,
        findingUpdatedAt: row.finding_updated_at,
      }
    } catch {
      return null
    }
  }

  deleteFindingAnalysis(findingId: string): void {
    // Try per-engagement DBs first
    for (const [, entry] of this.engagementDbs) {
      try {
        entry.drizzle.delete(finding_analysis)
          .where(eq(finding_analysis.finding_id, findingId))
          .run()
        return
      } catch { /* not in this DB */ }
    }

    // Fallback to root DB. May not have finding_analysis table.
    try {
      this.rootDb.delete(finding_analysis)
        .where(eq(finding_analysis.finding_id, findingId))
        .run()
    } catch { /* root DB may not have finding_analysis table */ }
  }

  getValidAnalysis(findingId: string): FindingAnalysis | null {
    const cached = this.getFindingAnalysis(findingId)
    if (!cached) return null
    const finding = this.getFinding(findingId)
    if (!finding) return null
    if (new Date(finding.updated_at).getTime() > cached.findingUpdatedAt) {
      return null
    }
    return cached
  }

  // ── Self-maintenance repair records (root DB) ──

  /** Insert or update a repair record. JSON columns are encoded here. */
  saveRepairRecord(record: Record<string, unknown>): void {
    const now = Date.now()
    const nullableText = (value: unknown): string | null =>
      value === null || value === undefined ? null : typeof value === "string" ? value : String(value)
    const nullableNumber = (value: unknown): number | null =>
      typeof value === "number" && Number.isFinite(value) ? value : null
    this._rootSqlite
      .query(
        `INSERT INTO repair_records (
          id, failure_id, fingerprint, engagement_id, run_id, component, error_type, status,
          fixer_identity, source_repo, base_sha, repair_branch, worktree_path, root_cause,
          risk_class, changed_files, regression_tests, verification, commit_sha,
          escalation_status, escalation, coordinator_decision, final_outcome,
          occurrences, attempts, owner_pid, owner_host, last_error, created_at, updated_at, dispatched_at, completed_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET
          failure_id=excluded.failure_id, fingerprint=excluded.fingerprint,
          engagement_id=excluded.engagement_id, run_id=excluded.run_id,
          component=excluded.component, error_type=excluded.error_type, status=excluded.status,
          fixer_identity=excluded.fixer_identity, source_repo=excluded.source_repo,
          base_sha=excluded.base_sha, repair_branch=excluded.repair_branch,
          worktree_path=excluded.worktree_path, root_cause=excluded.root_cause,
          risk_class=excluded.risk_class, changed_files=excluded.changed_files,
          regression_tests=excluded.regression_tests, verification=excluded.verification,
          commit_sha=excluded.commit_sha, escalation_status=excluded.escalation_status,
          escalation=excluded.escalation, coordinator_decision=excluded.coordinator_decision,
          final_outcome=excluded.final_outcome, occurrences=excluded.occurrences,
          attempts=excluded.attempts, owner_pid=excluded.owner_pid, owner_host=excluded.owner_host,
          last_error=excluded.last_error,
          updated_at=excluded.updated_at, dispatched_at=excluded.dispatched_at,
          completed_at=excluded.completed_at`,
      )
      .run(
        String(record.id),
        String(record.failureId ?? ""),
        String(record.fingerprint ?? ""),
        nullableText(record.engagementId),
        nullableText(record.runId),
        nullableText(record.component),
        nullableText(record.errorType),
        String(record.status ?? "DETECTED"),
        nullableText(record.fixerIdentity),
        nullableText(record.sourceRepo),
        nullableText(record.baseSha),
        nullableText(record.repairBranch),
        nullableText(record.worktreePath),
        nullableText(record.rootCause),
        nullableText(record.riskClass),
        JSON.stringify(record.changedFiles ?? []),
        JSON.stringify(record.regressionTests ?? []),
        record.verification ? JSON.stringify(record.verification) : null,
        nullableText(record.commitSha),
        nullableText(record.escalationStatus),
        record.escalation ? JSON.stringify(record.escalation) : null,
        nullableText(record.coordinatorDecision),
        nullableText(record.finalOutcome),
        typeof record.occurrences === "number" ? record.occurrences : 1,
        typeof record.attempts === "number" ? record.attempts : 0,
        nullableNumber(record.ownerPid),
        nullableText(record.ownerHost),
        nullableText(record.lastError),
        typeof record.createdAt === "number" ? record.createdAt : now,
        typeof record.updatedAt === "number" ? record.updatedAt : now,
        nullableNumber(record.dispatchedAt),
        nullableNumber(record.completedAt),
      )
  }

  private _repairRowToRecord(row: Record<string, unknown>): Record<string, unknown> | null {
    try {
      const parse = (value: unknown, fallback: unknown) => {
        if (typeof value !== "string" || value.length === 0) return fallback
        return JSON.parse(value)
      }
      return {
        id: row.id,
        failureId: row.failure_id,
        fingerprint: row.fingerprint,
        engagementId: row.engagement_id ?? undefined,
        runId: row.run_id ?? undefined,
        component: row.component ?? undefined,
        errorType: row.error_type ?? undefined,
        status: row.status,
        fixerIdentity: row.fixer_identity ?? undefined,
        sourceRepo: row.source_repo ?? undefined,
        baseSha: row.base_sha ?? undefined,
        repairBranch: row.repair_branch ?? undefined,
        worktreePath: row.worktree_path ?? undefined,
        rootCause: row.root_cause ?? undefined,
        riskClass: row.risk_class ?? undefined,
        changedFiles: parse(row.changed_files, []),
        regressionTests: parse(row.regression_tests, []),
        verification: parse(row.verification, undefined),
        commitSha: row.commit_sha ?? undefined,
        escalationStatus: row.escalation_status ?? undefined,
        escalation: parse(row.escalation, undefined),
        coordinatorDecision: row.coordinator_decision ?? undefined,
        finalOutcome: row.final_outcome ?? undefined,
        occurrences: typeof row.occurrences === "number" ? row.occurrences : 1,
        attempts: typeof row.attempts === "number" ? row.attempts : 0,
        ownerPid: typeof row.owner_pid === "number" ? row.owner_pid : undefined,
        ownerHost: row.owner_host ?? undefined,
        lastError: row.last_error ?? undefined,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        dispatchedAt: row.dispatched_at ?? undefined,
        completedAt: row.completed_at ?? undefined,
      }
    } catch {
      return null
    }
  }

  getRepairRecord(id: string): Record<string, unknown> | null {
    try {
      const row = this._rootSqlite
        .query("SELECT * FROM repair_records WHERE id = ?")
        .get(id) as Record<string, unknown> | null
      return row ? this._repairRowToRecord(row) : null
    } catch {
      return null
    }
  }

  listRepairRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): Array<Record<string, unknown>> {
    try {
      const clauses: string[] = []
      const params: Array<string | number> = []
      if (filter?.status) { clauses.push("status = ?"); params.push(filter.status) }
      if (filter?.fingerprint) { clauses.push("fingerprint = ?"); params.push(filter.fingerprint) }
      if (filter?.engagementId) { clauses.push("engagement_id = ?"); params.push(filter.engagementId) }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : ""
      const limit = filter?.limit && filter.limit > 0 ? Math.min(500, Math.floor(filter.limit)) : 100
      const rows = this._rootSqlite
        .query(`SELECT * FROM repair_records ${where} ORDER BY created_at DESC, id DESC LIMIT ?`)
        .all(...params, limit) as Array<Record<string, unknown>>
      return rows.map((row) => this._repairRowToRecord(row)).filter((r): r is Record<string, unknown> => r !== null)
    } catch {
      return []
    }
  }

  appendRepairEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void {
    const now = Date.now()
    this._rootSqlite
      .query(
        `INSERT INTO repair_events (id, repair_id, kind, detail, metadata, created_at)
         VALUES (?,?,?,?,?,?)`,
      )
      .run(
        `rev-${now.toString(36)}-${crypto.randomUUID().slice(0, 8)}`,
        repairId,
        kind,
        detail,
        metadata ? JSON.stringify(metadata) : null,
        now,
      )
  }

  getRepairEvents(repairId: string): Array<{ id: string; repairId: string; kind: string; detail: string; metadata?: Record<string, unknown>; createdAt: number }> {
    try {
      const rows = this._rootSqlite
        .query("SELECT * FROM repair_events WHERE repair_id = ? ORDER BY created_at ASC, rowid ASC")
        .all(repairId) as Array<Record<string, unknown>>
      return rows.map((row) => ({
        id: String(row.id),
        repairId: String(row.repair_id),
        kind: String(row.kind),
        detail: String(row.detail),
        metadata: typeof row.metadata === "string" ? JSON.parse(row.metadata) : undefined,
        createdAt: Number(row.created_at),
      }))
    } catch {
      return []
    }
  }

  // ── Orchestration: tasks, execution attempts, ownership leases ──

  saveTask(
    task: AssessmentTask,
    options?: TransitionOptions,
  ): AssessmentTask {
    const pe = this._ensureEngagementDb(task.engagementId)
    const now = Date.now()
    const createdAt = Date.parse(task.createdAt)
    const updatedAt = Date.parse(task.updatedAt)
    const audit = pe.db.transaction((): { event: string; message: string } | null => {
      const existing = pe.db
        .query("SELECT status FROM assessment_tasks WHERE id = ? AND engagement_id = ?")
        .get(task.taskId, task.engagementId) as { status?: string } | null
      if (existing) {
        const transition = validateTaskTransition(existing.status as TaskStatus, task.status, options)
        if (!transition.ok) throw new Error(`Task ${task.taskId}: ${transition.reason}`)
        pe.db
          .query(
            `UPDATE assessment_tasks SET phase_id = ?, objective = ?, source = ?, source_id = ?,
             status = ?, dependencies = ?, priority = ?, attempt_count = ?, execution_id = ?,
             evidence_references = ?, capabilities = ?, target = ?, completion_contract = ?, dedup_key = ?, updated_at = ?
             WHERE id = ? AND engagement_id = ?`,
          )
          .run(
            task.phaseId ?? null,
            task.objective,
            task.source,
            task.sourceId ?? null,
            task.status,
            JSON.stringify(task.dependencies ?? []),
            task.priority,
            task.attemptCount,
            task.executionId ?? null,
            JSON.stringify(task.evidenceReferences ?? []),
            task.capabilities ? JSON.stringify(task.capabilities) : null,
            task.target ?? null,
            task.completionContract ? JSON.stringify(task.completionContract) : null,
            task.dedupKey,
            Number.isFinite(updatedAt) ? updatedAt : now,
            task.taskId,
            task.engagementId,
          )
        return existing.status === task.status
          ? null
          : {
              event: "TASK_TRANSITION",
              message: `${task.taskId}: ${existing.status} -> ${task.status}${options?.reason ? ` (${options.reason})` : ""}`,
            }
      }
      pe.db
        .query(
          `INSERT INTO assessment_tasks (id, engagement_id, phase_id, objective, source, source_id,
           status, dependencies, priority, attempt_count, execution_id, evidence_references,
           capabilities, target, completion_contract, dedup_key, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(
          task.taskId,
          task.engagementId,
          task.phaseId ?? null,
          task.objective,
          task.source,
          task.sourceId ?? null,
          task.status,
          JSON.stringify(task.dependencies ?? []),
          task.priority,
          task.attemptCount,
          task.executionId ?? null,
          JSON.stringify(task.evidenceReferences ?? []),
          task.capabilities ? JSON.stringify(task.capabilities) : null,
          task.target ?? null,
          task.completionContract ? JSON.stringify(task.completionContract) : null,
          task.dedupKey,
          Number.isFinite(createdAt) ? createdAt : now,
          Number.isFinite(updatedAt) ? updatedAt : now,
        )
      return { event: "TASK_CREATED", message: `${task.taskId} (${task.source}): ${task.objective}` }
    })()
    if (audit) {
      try {
        this.appendAuditLog(task.engagementId, audit.event, audit.message, {
          taskId: task.taskId,
          status: task.status,
          source: task.source,
          reason: options?.reason ?? null,
        })
      } catch { /* audit is best-effort */ }
    }
    return this.getTask(task.engagementId, task.taskId) ?? task
  }

  getTask(engagementId: string, taskId: string): AssessmentTask | null {
    const pe = this._getEngagementDb(engagementId)
    if (!pe) return null
    const row = pe.db
      .query("SELECT * FROM assessment_tasks WHERE engagement_id = ? AND id = ?")
      .get(engagementId, taskId) as Record<string, unknown> | null
    return row ? toAssessmentTask(row) : null
  }

  listTasks(engagementId: string): AssessmentTask[] {
    const pe = this._getEngagementDb(engagementId)
    if (!pe) return []
    const rows = pe.db
      .query("SELECT * FROM assessment_tasks WHERE engagement_id = ? ORDER BY priority DESC, created_at ASC, rowid ASC")
      .all(engagementId) as Array<Record<string, unknown>>
    return rows.map(toAssessmentTask)
  }

  transitionTask(
    engagementId: string,
    taskId: string,
    status: TaskStatus,
    options?: TransitionOptions,
  ): AssessmentTask {
    const current = this.getTask(engagementId, taskId)
    if (!current) throw new Error(`Task ${taskId} not found for engagement ${engagementId}`)
    const transition = validateTaskTransition(current.status, status, options)
    if (!transition.ok) throw new Error(`Task ${taskId}: ${transition.reason}`)
    return this.saveTask({ ...current, status, updatedAt: new Date().toISOString() }, options)
  }

  recordTaskExecution(attempt: TaskExecutionRecord): void {
    const pe = this._ensureEngagementDb(attempt.engagementId)
    pe.db
      .query(
        `INSERT INTO task_executions (id, task_id, engagement_id, idempotency_key, attempt_number,
         status, worker_identity, side_effecting, result_reference, evidence_references, failure_class,
         failure_detail, recovery_decision, checkpoint_id, started_at, completed_at, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        attempt.executionId,
        attempt.taskId,
        attempt.engagementId,
        attempt.idempotencyKey,
        attempt.attemptNumber,
        attempt.status,
        attempt.workerIdentity ?? null,
        attempt.sideEffecting === undefined ? null : attempt.sideEffecting ? 1 : 0,
        attempt.resultReference ?? null,
        JSON.stringify(attempt.evidenceReferences ?? []),
        attempt.failureClass ?? null,
        attempt.failureDetail ?? null,
        attempt.recoveryDecision ?? null,
        attempt.checkpointId ?? null,
        attempt.startedAt ? Date.parse(attempt.startedAt) : null,
        attempt.completedAt ? Date.parse(attempt.completedAt) : null,
        Date.parse(attempt.createdAt) || Date.now(),
      )
    try {
      this.appendAuditLog(
        attempt.engagementId,
        "TASK_EXECUTION_RECORDED",
        `${attempt.executionId} task=${attempt.taskId} attempt=${attempt.attemptNumber} status=${attempt.status}${attempt.failureClass ? ` failure=${attempt.failureClass}` : ""}`,
        { executionId: attempt.executionId, taskId: attempt.taskId, status: attempt.status },
      )
    } catch { /* audit is best-effort */ }
  }

  /** Atomically insert an IN_FLIGHT attempt and move its task to RUNNING. */
  beginTaskExecutionAtomic(attempt: TaskExecutionRecord, task: AssessmentTask): AssessmentTask {
    const pe = this._ensureEngagementDb(task.engagementId)
    const now = Date.now()
    const updatedAt = Date.parse(task.updatedAt)
    pe.db.transaction(() => {
      const existing = pe.db
        .query("SELECT status FROM assessment_tasks WHERE id = ? AND engagement_id = ?")
        .get(task.taskId, task.engagementId) as { status?: string } | null
      if (!existing) throw new Error(`Task ${task.taskId} not found for engagement ${task.engagementId}`)
      let from = existing.status as TaskStatus
      if (from === "PENDING" || from === "FAILED" || from === "BLOCKED") {
        const toReady = validateTaskTransition(from, "READY")
        if (!toReady.ok) throw new Error(`Task ${task.taskId}: ${toReady.reason}`)
        from = "READY"
      }
      const transition = validateTaskTransition(from, task.status)
      if (!transition.ok) throw new Error(`Task ${task.taskId}: ${transition.reason}`)
      pe.db
        .query(
          `INSERT INTO task_executions (id, task_id, engagement_id, idempotency_key, attempt_number,
           status, worker_identity, side_effecting, result_reference, evidence_references, failure_class,
           failure_detail, recovery_decision, checkpoint_id, started_at, completed_at, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(
          attempt.executionId, attempt.taskId, attempt.engagementId, attempt.idempotencyKey, attempt.attemptNumber,
          attempt.status, attempt.workerIdentity ?? null,
          attempt.sideEffecting === undefined ? null : attempt.sideEffecting ? 1 : 0,
          attempt.resultReference ?? null, JSON.stringify(attempt.evidenceReferences ?? []),
          attempt.failureClass ?? null, attempt.failureDetail ?? null, attempt.recoveryDecision ?? null,
          attempt.checkpointId ?? null, attempt.startedAt ? Date.parse(attempt.startedAt) : null,
          attempt.completedAt ? Date.parse(attempt.completedAt) : null, Date.parse(attempt.createdAt) || now,
        )
      pe.db
        .query(
          `UPDATE assessment_tasks SET phase_id = ?, objective = ?, source = ?, source_id = ?,
           status = ?, dependencies = ?, priority = ?, attempt_count = ?, execution_id = ?,
           evidence_references = ?, capabilities = ?, target = ?, completion_contract = ?, dedup_key = ?, updated_at = ?
           WHERE id = ? AND engagement_id = ?`,
        )
        .run(
          task.phaseId ?? null, task.objective, task.source, task.sourceId ?? null, task.status,
          JSON.stringify(task.dependencies ?? []), task.priority, task.attemptCount, task.executionId ?? null,
          JSON.stringify(task.evidenceReferences ?? []), task.capabilities ? JSON.stringify(task.capabilities) : null,
          task.target ?? null, task.completionContract ? JSON.stringify(task.completionContract) : null,
          task.dedupKey, Number.isFinite(updatedAt) ? updatedAt : now, task.taskId, task.engagementId,
        )
    })()
    return this.getTask(task.engagementId, task.taskId) ?? task
  }

  updateTaskExecution(
    engagementId: string,
    executionId: string,
    patch: Partial<Pick<TaskExecutionRecord,
      "status" | "workerIdentity" | "sideEffecting" | "resultReference" | "evidenceReferences" |
      "failureClass" | "failureDetail" | "recoveryDecision" | "checkpointId" |
      "startedAt" | "completedAt">>,
  ): void {
    const pe = this._ensureEngagementDb(engagementId)
    const columns: string[] = []
    const params: Array<string | number | null> = []
    const set = (column: string, value: string | number | null) => {
      columns.push(`${column} = ?`)
      params.push(value)
    }
    if (patch.status !== undefined) {
      const existing = pe.db
        .query("SELECT status FROM task_executions WHERE id = ? AND engagement_id = ?")
        .get(executionId, engagementId) as { status?: string } | null
      if (!existing) {
        throw new Error(`Task execution ${executionId} not found for engagement ${engagementId}`)
      }
      const transition = validateExecutionTransition(String(existing.status ?? ""), patch.status)
      if (!transition.ok) {
        throw new Error(`Task execution ${executionId}: ${transition.reason}`)
      }
      set("status", patch.status)
    }
    if (patch.workerIdentity !== undefined) set("worker_identity", patch.workerIdentity)
    if (patch.sideEffecting !== undefined) set("side_effecting", patch.sideEffecting ? 1 : 0)
    if (patch.resultReference !== undefined) set("result_reference", patch.resultReference)
    if (patch.evidenceReferences !== undefined) set("evidence_references", JSON.stringify(patch.evidenceReferences))
    if (patch.failureClass !== undefined) set("failure_class", patch.failureClass)
    if (patch.failureDetail !== undefined) set("failure_detail", patch.failureDetail)
    if (patch.recoveryDecision !== undefined) set("recovery_decision", patch.recoveryDecision)
    if (patch.checkpointId !== undefined) set("checkpoint_id", patch.checkpointId)
    if (patch.startedAt !== undefined) set("started_at", patch.startedAt ? Date.parse(patch.startedAt) : null)
    if (patch.completedAt !== undefined) set("completed_at", patch.completedAt ? Date.parse(patch.completedAt) : null)
    if (columns.length === 0) return
    params.push(executionId, engagementId)
    pe.db
      .query(`UPDATE task_executions SET ${columns.join(", ")} WHERE id = ? AND engagement_id = ?`)
      .run(...params)
  }

  getTaskExecutions(engagementId: string, taskId?: string): TaskExecutionRecord[] {
    const pe = this._getEngagementDb(engagementId)
    if (!pe) return []
    const rows = taskId
      ? (pe.db
          .query("SELECT * FROM task_executions WHERE engagement_id = ? AND task_id = ? ORDER BY created_at ASC, attempt_number ASC, rowid ASC")
          .all(engagementId, taskId) as Array<Record<string, unknown>>)
      : (pe.db
          .query("SELECT * FROM task_executions WHERE engagement_id = ? ORDER BY created_at ASC, attempt_number ASC, rowid ASC")
          .all(engagementId) as Array<Record<string, unknown>>)
    return rows.map(toTaskExecutionRecord)
  }

  claimEngagementOwner(
    engagementId: string,
    ownerId: string,
    ttlMs = 15 * 60 * 1000,
  ): { acquired: boolean; owner: EngagementOwner | null } {
    const now = Date.now()
    const expires = now + Math.max(1000, ttlMs)
    // A process that dies hard (crash, SIGKILL) leaves its lease behind until
    // expires_at. On the same host the pid tells us whether the owner still
    // exists, so a crashed run does not block recovery for the whole TTL.
    const existing = this._rootSqlite
      .query("SELECT * FROM engagement_locks WHERE engagement_id = ?")
      .get(engagementId) as Record<string, unknown> | null
    if (existing && String(existing.owner_id) !== ownerId) {
      const holderPid = typeof existing.pid === "number" ? existing.pid : undefined
      const holderHost = typeof existing.host === "string" ? existing.host : undefined
      if (
        holderHost === hostname() &&
        holderPid !== undefined &&
        holderPid !== process.pid &&
        !isProcessAlive(holderPid)
      ) {
        this._rootSqlite
          .query(
            `UPDATE engagement_locks SET expires_at = ?
             WHERE engagement_id = ? AND owner_id = ? AND fencing_token = ?`,
          )
          .run(now - 1, engagementId, String(existing.owner_id), Number(existing.fencing_token ?? 0))
      }
    }
    const toOwner = (row: Record<string, unknown>): EngagementOwner => ({
      engagementId: String(row.engagement_id),
      ownerId: String(row.owner_id),
      pid: typeof row.pid === "number" ? row.pid : undefined,
      host: typeof row.host === "string" ? row.host : undefined,
      claimedAt: new Date(Number(row.claimed_at)).toISOString(),
      expiresAt: new Date(Number(row.expires_at)).toISOString(),
      fencingToken: Number(row.fencing_token ?? 0),
    })
    // One atomic statement: insert when unowned, refresh when the caller
    // already owns it, and take over only when the existing lease expired.
    // Cross-process racers therefore get exactly one winner instead of
    // failing with a deferred-transaction upgrade error.
    const result = this._rootSqlite
      .query(
        `INSERT INTO engagement_locks (engagement_id, owner_id, pid, host, claimed_at, expires_at, fencing_token)
         VALUES (?, ?, ?, ?, ?, ?, 1)
         ON CONFLICT(engagement_id) DO UPDATE SET
           owner_id = excluded.owner_id,
           pid = excluded.pid,
           host = excluded.host,
           claimed_at = CASE
             WHEN engagement_locks.owner_id = excluded.owner_id THEN engagement_locks.claimed_at
             ELSE excluded.claimed_at
           END,
           expires_at = excluded.expires_at,
           fencing_token = CASE
             WHEN engagement_locks.owner_id = excluded.owner_id THEN engagement_locks.fencing_token
             ELSE engagement_locks.fencing_token + 1
           END
         WHERE engagement_locks.owner_id = excluded.owner_id
            OR engagement_locks.expires_at < excluded.claimed_at`,
      )
      .run(engagementId, ownerId, process.pid, hostname(), now, expires)
    const changes = (result as { changes?: number }).changes ?? 0
    const row = this._rootSqlite
      .query("SELECT * FROM engagement_locks WHERE engagement_id = ?")
      .get(engagementId) as Record<string, unknown> | null
    return {
      acquired: changes > 0,
      owner: row ? toOwner(row) : null,
    }
  }

  renewEngagementOwner(
    engagementId: string,
    ownerId: string,
    fencingToken: number,
    ttlMs = 15 * 60 * 1000,
  ): { renewed: boolean; owner: EngagementOwner | null } {
    const now = Date.now()
    const expires = now + Math.max(1000, ttlMs)
    const result = this._rootSqlite
      .query(
        `UPDATE engagement_locks SET expires_at = ?
         WHERE engagement_id = ? AND owner_id = ? AND fencing_token = ? AND expires_at >= ?`,
      )
      .run(expires, engagementId, ownerId, fencingToken, now)
    const changes = (result as { changes?: number }).changes ?? 0
    const row = this._rootSqlite
      .query("SELECT * FROM engagement_locks WHERE engagement_id = ?")
      .get(engagementId) as Record<string, unknown> | null
    const owner = row
      ? {
          engagementId: String(row.engagement_id),
          ownerId: String(row.owner_id),
          pid: typeof row.pid === "number" ? row.pid : undefined,
          host: typeof row.host === "string" ? row.host : undefined,
          claimedAt: new Date(Number(row.claimed_at)).toISOString(),
          expiresAt: new Date(Number(row.expires_at)).toISOString(),
          fencingToken: Number(row.fencing_token ?? 0),
        }
      : null
    return { renewed: changes > 0, owner }
  }

  releaseEngagementOwner(engagementId: string, ownerId: string): boolean {
    // Keep the row with an expired timestamp so the fencing token keeps
    // increasing across releases and stale owners cannot renew.
    const result = this._rootSqlite
      .query("UPDATE engagement_locks SET expires_at = 0 WHERE engagement_id = ? AND owner_id = ?")
      .run(engagementId, ownerId)
    return (result as { changes?: number }).changes ? (result as { changes: number }).changes > 0 : false
  }

  getEngagementOwner(engagementId: string): EngagementOwner | null {
    const row = this._rootSqlite
      .query("SELECT * FROM engagement_locks WHERE engagement_id = ?")
      .get(engagementId) as Record<string, unknown> | null
    if (!row) return null
    if (Number(row.expires_at) < Date.now()) return null
    return {
      engagementId: String(row.engagement_id),
      ownerId: String(row.owner_id),
      pid: typeof row.pid === "number" ? row.pid : undefined,
      host: typeof row.host === "string" ? row.host : undefined,
      claimedAt: new Date(Number(row.claimed_at)).toISOString(),
      expiresAt: new Date(Number(row.expires_at)).toISOString(),
      fencingToken: Number(row.fencing_token ?? 0),
    }
  }
}
