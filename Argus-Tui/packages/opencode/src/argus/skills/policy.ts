/**
 * Role policy for the Argus Skill Intelligence library.
 *
 * The library is a security methodology corpus, not a general-purpose skill
 * store. Each security role may only select skills whose declared assessment
 * phases intersect the role's permitted phases. Generic roles (build, plan,
 * explore, ...) and Code Refactor keep the filesystem skill mechanism but do
 * not receive security library skills.
 *
 * Pure metadata policy: this module reads no document and grants no execution
 * authority. A skill can never widen a role's tool permissions or scope.
 */

import type { SkillRecord } from "./types"

export const DEFAULT_SKILL_ROLE = "authority-coordinator"

/** `null` phases means every library phase (the root coordinator). */
const ROLE_SKILL_PHASES: Record<string, readonly string[] | "all"> = {
  "authority-coordinator": "all",
  recon: ["recon", "api_discovery", "auth_detection"],
  "vuln-scan": ["vuln_scan", "ai_testing", "api_discovery", "auth_detection"],
  attacker: [
    "vuln_scan",
    "post_exploitation",
    "exploit",
    "ai_testing",
    "api_discovery",
    "auth_detection",
  ],
  verifier: ["verification", "vuln_scan"],
  reporter: ["reporting"],
}

const ROLE_PRIMARY_PHASE: Record<string, string> = {
  "authority-coordinator": "recon",
  recon: "recon",
  "vuln-scan": "vuln_scan",
  attacker: "vuln_scan",
  verifier: "verification",
  reporter: "reporting",
}

export interface RoleSkillPolicy {
  role: string
  /** Whether this role may receive Argus security library skills at all. */
  library: boolean
  /** Permitted skill phases; `"all"` for the coordinator, `[]` when ineligible. */
  phases: readonly string[] | "all"
  preferredPhase: string
  reason: string
}

export function normalizeSkillRole(role?: string): string {
  const normalized = String(role ?? "").trim().toLowerCase()
  return normalized || DEFAULT_SKILL_ROLE
}

export function skillPolicyForRole(role?: string): RoleSkillPolicy {
  const normalized = normalizeSkillRole(role)
  const phases = ROLE_SKILL_PHASES[normalized]
  if (phases === undefined) {
    return {
      role: normalized,
      library: false,
      phases: [],
      preferredPhase: "",
      reason: `role ${normalized} does not receive Argus security library skills; only filesystem skills are available`,
    }
  }
  return {
    role: normalized,
    library: true,
    phases,
    preferredPhase: ROLE_PRIMARY_PHASE[normalized] ?? "recon",
    reason:
      phases === "all"
        ? `role ${normalized} may use any Argus library skill phase`
        : `role ${normalized} may use Argus library skills for phases: ${phases.join(", ")}`,
  }
}

/** True when *role* may receive the given library record. */
export function roleAllowsSkillRecord(
  role: string | undefined,
  record: Pick<SkillRecord, "phases"> & { id?: string },
): boolean {
  const policy = skillPolicyForRole(role)
  if (!policy.library) return false
  if (policy.phases === "all") return true
  const recordPhases = Array.isArray(record.phases) ? record.phases : []
  return recordPhases.some((phase) => policy.phases.includes(phase))
}

/** Human-readable explanation for a role denial (safe for prompts/errors). */
export function roleSkillDeniedReason(
  role: string | undefined,
  record: Pick<SkillRecord, "phases"> & { id?: string },
): string {
  const policy = skillPolicyForRole(role)
  if (!policy.library) return policy.reason
  const phases = policy.phases === "all" ? ["all"] : [...policy.phases]
  const recordPhases = Array.isArray(record.phases) && record.phases.length > 0 ? record.phases : ["none"]
  return (
    `skill ${record.id ?? "unknown"} declares phases [${recordPhases.join(", ")}], ` +
    `which are outside role ${policy.role} permitted skill phases [${phases.join(", ")}]`
  )
}
