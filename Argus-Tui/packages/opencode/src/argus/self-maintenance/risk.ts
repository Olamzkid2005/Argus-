/**
 * Repair safety classification — the security boundary of autonomous repair.
 *
 * Low-risk, isolated corrections (localized deterministic logic defects, wrong
 * return values, isolated parsing/transform bugs) may be implemented and
 * verified by the fixer on its isolated branch.
 *
 * Anything touching security boundaries, shared state, persistence schemas,
 * orchestration, TUI lifecycle or process management is high-risk: the fixer
 * must stop before editing and escalate to the Authority Coordinator.
 *
 * Classification is based on actual impact (paths + interfaces + keywords),
 * never on the number of modified lines.
 */

import type { RiskClass } from "./types"

export interface RiskInput {
  /** Files the proposed correction would modify, relative to the Argus root. */
  files: string[]
  /** Optional explicit interface/component hints from the defect context. */
  component?: string
  operation?: string
  /** Free-form description of the proposed change (from the strategy). */
  description?: string
}

export interface RiskAssessment {
  riskClass: RiskClass
  reasons: string[]
}

interface ProtectedRule {
  label: string
  pattern: RegExp
}

/**
 * Protected surfaces. Patterns match normalized POSIX paths relative to the
 * Argus repo root (e.g. `Argus-Tui/packages/opencode/src/...` or
 * `argus-workers/...`).
 */
const PROTECTED_RULES: ProtectedRule[] = [
  {
    label: "authorization/authentication mechanism",
    pattern: /(^|\/)(auth|authentication|authorization|permission|permissions|identity|acl)(\/|\.|-|_)/i,
  },
  { label: "security boundary module", pattern: /(^|\/)(security|scope-guard|effective_scope|subagent-permissions)(\/|\.|-|_)/i },
  {
    label: "engagement execution policy",
    pattern: /(engagement_policy|runtime\/governance|pre_gate|planner\/executor|approval\.ts|replan-rules|loop_budget|rate-budget|rate_budget)/i,
  },
  {
    label: "network egress enforcement",
    pattern: /((^|\/)egress(\/|\.|-|_)|network[_-]?policy|browser\/engagement-egress|browser\/egress|scope_validator)/i,
  },
  {
    label: "tool permissions / registry",
    pattern: /(tool\/argus-tools|argus-tools\.generated|argus-tools\.specs|tool\/registry|tool_definitions|security-roles\.ts)/i,
  },
  {
    label: "evidence integrity or verification authority",
    pattern: /(verification_authority|verification-contracts|(^|\/)verification\/|(^|\/)evidence\/|finding-identity|signing|hmac)/i,
  },
  {
    label: "secret management",
    pattern: /(encryption|credentials|(^|\/)secrets?(\/|\.|-|_)|keychain|storage\/encrypted|master-key|(^|\/)\.env)/i,
  },
  {
    label: "database schema or destructive migration",
    pattern: /(schema\.sql\.ts|(^|\/)migrations?(\/|\.|_)|sqlite_backend|(^|\/)database\/|(^|\/)sql\.ts)/i,
  },
  {
    label: "shared persistence structure",
    pattern: /(engagement\/store\.ts|storage\/paths\.ts|spec\/store|incremental_intelligence\/store|closeout_store|fix_gate_store|durable_job|background\/journal)/i,
  },
  {
    label: "core agent orchestration architecture",
    pattern: /(session\/prompt|session\/processor|session\/tools|session\/run-state|session\/llm|background\/job|tool\/task\.ts|agent\/agent\.ts|agent\/subagent-permissions|workflow-runner|self-maintenance\/(coordinator|fixer)|argus\/bridge\/supervisor)/i,
  },
  {
    label: "critical TUI lifecycle management",
    pattern: /(cli\/cmd\/tui\/(app\.tsx|thread\.ts|worker\.ts)|(^|\/)src\/index\.ts|argus\/launcher\.ts|argus\/index\.ts|tui\/assessment-run)/i,
  },
  {
    label: "runtime process management",
    pattern: /(util\/process\.ts|process_ownership|(^|\/)sandbox|aee\/backend)/i,
  },
  {
    label: "dependency manifest or lockfile",
    pattern: /(package\.json|bun\.lock|package-lock\.json|pyproject\.toml|requirements|Dockerfile|docker-compose)/i,
  },
  {
    label: "public interface or broad downstream contract",
    pattern: /(packages\/core\/src\/index|packages\/sdk\/|packages\/plugin\/src\/|src\/index\.ts$|public[-_]api|contracts\/)/i,
  },
  {
    label: "self-maintenance kernel (the repair system itself)",
    pattern: /^Argus-Tui\/packages\/opencode\/src\/argus\/self-maintenance\//i,
  },
  {
    label: "argus runtime module (deny-by-default for Argus internals)",
    pattern: /^Argus-Tui\/packages\/opencode\/src\/argus\//i,
  },
  {
    label: "core runtime module",
    pattern:
      /^Argus-Tui\/packages\/opencode\/src\/(account|acp|agent|audio|auth|background|bus|cli|command|config|control-plane|effect|env|format|git|ide|id|image|installation|installation|lsp|mcp|patch|permission|plugin|project|provider|pty-preparation|question|reference|server|session|share|shell|skill|snapshot|storage|sync|tool|util|worktree)\//i,
  },
  {
    label: "python control plane / orchestration / learning",
    pattern: /\.py$/i,
  },
  {
    label: "python control plane / orchestration / learning",
    pattern: /(^|\/)(control_plane|orchestrator_pkg|spec|incremental_intelligence|events|cli|detection|flows)(\/|\.|_)/i,
  },
  {
    label: "environment/verification/mcp runtime",
    pattern: /(^|\/)(mcp_server|mcp_transport|celery_app|celery_worker_launcher|shutdown_handler|health_monitor|health_server|distributed_lock|checkpoint_manager|dead_letter_queue|error_classifier|exceptions|di_container|job_schema)(\.py)?$/i,
  },
  {
    label: "python runtime governance / evidence",
    pattern: /(^|\/)(aee|agent)\/(coordinator|swarm|action_policy|blitz|supervisor)\.py$/i,
  },
  {
    label: "python tool / engagement boundary",
    pattern: /(^|\/)runtime\/(fix_gate|decision_checkpoint|security_audit|closeout|governance|engagement_policy|pre_gate|event_stream|egress_authority)/i,
  },
  {
    label: "python tool / engagement boundary",
    pattern: /(^|\/)tools\/(effective_scope|scope_validator|process_ownership|tool_runner|run_engagement|record_subagent_result)/i,
  },
]

/** Paths outside the authorized Argus source scope. */
const ALLOWED_SCOPE: RegExp[] = [
  /^Argus-Tui\/packages\/opencode\/src\//,
  /^Argus-Tui\/packages\/opencode\/test\//,
  /^argus-workers\/(?!database\/migrations\/)(?!venv\/)(?!\.venv\/).*\.py$/,
  /^docs\//,
]

const NORMALIZE = (file: string) => file.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "")

function isWithinArgusScope(file: string): boolean {
  return ALLOWED_SCOPE.some((pattern) => pattern.test(file))
}

/**
 * Classify a proposed correction.
 *
 * `protected-path` evidence always forces `high`. Everything else is `low`
 * unless the change cannot be placed inside the Argus source scope, in which
 * case safety cannot be established and it is escalated as high risk.
 */
function isAbsoluteLike(file: string): boolean {
  return /^(?:[a-zA-Z]:[\\/]|[\\/]|~)/.test(file)
}

export function classifyRepairRisk(input: RiskInput): RiskAssessment {
  const reasons: string[] = []
  const normalized = input.files.map((file) => ({ raw: file, rel: NORMALIZE(file) }))

  for (const { raw, rel: file } of normalized) {
    if (isAbsoluteLike(raw)) {
      reasons.push(`absolute path is not allowed: ${raw}`)
    }
    if (!isWithinArgusScope(file)) {
      reasons.push(`path outside authorized Argus source scope: ${file}`)
    }
    for (const rule of PROTECTED_RULES) {
      if (rule.pattern.test(file)) {
        reasons.push(`${rule.label}: ${file}`)
      }
    }
  }

  const contextText = `${input.component ?? ""} ${input.operation ?? ""} ${input.description ?? ""}`
  if (/(auth|permission|policy|egress|security|secret|credential|evidence.*integrity|schema|migration|orchestrat|tui.*lifecycle)/i.test(contextText)) {
    reasons.push(`defect context touches a protected surface: ${contextText.trim().slice(0, 120)}`)
  }

  if (reasons.length > 0) return { riskClass: "high", reasons: Array.from(new Set(reasons)) }
  return { riskClass: "low", reasons: [] }
}

export function isProtectedPath(file: string): boolean {
  if (isAbsoluteLike(file)) return true
  const normalized = NORMALIZE(file)
  return PROTECTED_RULES.some((rule) => rule.pattern.test(normalized)) || !isWithinArgusScope(normalized)
}

export function protectedRuleLabels(): Array<{ label: string; pattern: RegExp }> {
  return PROTECTED_RULES.map((rule) => ({ label: rule.label, pattern: rule.pattern }))
}
