/**
 * Versioned verification contracts — the TypeScript reader (P6).
 *
 * The catalogue lives at `contracts/verification_contracts.json` and is shared
 * with the Python reproduction engine, so a category cannot mean one thing on
 * the worker side and something else in the TUI. A contract only names an
 * implementation when a real verifier exists for it; a type that resolves to no
 * contract (or to a contract that does not list `typescript`) must be reported
 * `UNSUPPORTED`, never simulated.
 */

import { readFileSync } from "fs"
import { join } from "path"

import { PROJECT_ROOT } from "../shared/path"
import { ProofStatus } from "../shared/types"

export const CONTRACT_CATALOG_PATH = join(
  PROJECT_ROOT,
  "contracts",
  "verification_contracts.json",
)

export const CONTRACT_SCHEMA_VERSION = 1

export type Implementation = "python" | "typescript"

export interface VerificationContract {
  contractId: string
  version: string
  category: string
  aliases: string[]
  verifierId: string
  verifierVersion: string
  implementations: Implementation[]
  requiredPrerequisites: string[]
  authorization: {
    required: boolean
    scope: string
    targetSchemes: string[]
    requiresEgressPolicy: boolean
    revalidateRedirects: boolean
    deniedWhen: string[]
  }
  targetTypes: string[]
  procedure: { method: string; steps: string[]; maxRequests: number; maxRedirects: number }
  positiveOracle: string
  negativeOracle: string
  requiredEvidence: string[]
  requiredControls: string[]
  limits: {
    perRequestTimeoutSeconds: number
    totalTimeoutSeconds: number
    maxRequests: number
    maxRedirects: number
  }
  failureSemantics: Record<string, string>
  unsupportedConditions: string[]
}

interface RawContract {
  contract_id: string
  version: string
  category: string
  aliases?: string[]
  verifier_id: string
  verifier_version: string
  implementations?: string[]
  required_prerequisites?: string[]
  authorization?: Record<string, unknown>
  target_types?: string[]
  procedure?: Record<string, unknown>
  positive_oracle: string
  negative_oracle: string
  required_evidence?: string[]
  required_controls?: string[]
  limits?: Record<string, number>
  failure_semantics?: Record<string, string>
  unsupported_conditions?: string[]
}

function normalise(value: string): string {
  return (value ?? "").trim().toLowerCase().replace(/ /g, "-").replace(/_/g, "-")
}

function toContract(raw: RawContract): VerificationContract {
  const authorization = raw.authorization ?? {}
  const procedure = raw.procedure ?? {}
  const limits = raw.limits ?? {}
  return {
    contractId: raw.contract_id,
    version: raw.version,
    category: raw.category,
    aliases: raw.aliases ?? [],
    verifierId: raw.verifier_id,
    verifierVersion: raw.verifier_version,
    implementations: (raw.implementations ?? []) as Implementation[],
    requiredPrerequisites: raw.required_prerequisites ?? [],
    authorization: {
      required: Boolean(authorization.required ?? true),
      scope: String(authorization.scope ?? "engagement"),
      targetSchemes: (authorization.target_schemes as string[] | undefined) ?? [],
      requiresEgressPolicy: Boolean(authorization.requires_egress_policy ?? true),
      revalidateRedirects: Boolean(authorization.revalidate_redirects ?? true),
      deniedWhen: (authorization.denied_when as string[] | undefined) ?? [],
    },
    targetTypes: raw.target_types ?? [],
    procedure: {
      method: String(procedure.method ?? ""),
      steps: (procedure.steps as string[] | undefined) ?? [],
      maxRequests: Number(procedure.max_requests ?? limits.max_requests ?? 0),
      maxRedirects: Number(procedure.max_redirects ?? limits.max_redirects ?? 0),
    },
    positiveOracle: raw.positive_oracle,
    negativeOracle: raw.negative_oracle,
    requiredEvidence: raw.required_evidence ?? [],
    requiredControls: raw.required_controls ?? [],
    limits: {
      perRequestTimeoutSeconds: Number(limits.per_request_timeout_seconds ?? 10),
      totalTimeoutSeconds: Number(limits.total_timeout_seconds ?? 45),
      maxRequests: Number(limits.max_requests ?? 6),
      maxRedirects: Number(limits.max_redirects ?? 3),
    },
    failureSemantics: raw.failure_semantics ?? {},
    unsupportedConditions: raw.unsupported_conditions ?? [],
  }
}

let _catalog: VerificationContract[] | null = null

/** Load and validate the shared catalogue. Throws when it is malformed. */
export function loadVerificationContracts(path = CONTRACT_CATALOG_PATH): VerificationContract[] {
  if (_catalog && path === CONTRACT_CATALOG_PATH) return _catalog
  const raw = JSON.parse(readFileSync(path, "utf-8")) as {
    schema_version?: number
    contracts?: RawContract[]
  }
  if (raw.schema_version !== CONTRACT_SCHEMA_VERSION) {
    throw new Error(
      `verification contract catalogue schema ${String(raw.schema_version)} is not ${CONTRACT_SCHEMA_VERSION}`,
    )
  }
  if (!Array.isArray(raw.contracts) || raw.contracts.length === 0) {
    throw new Error("verification contract catalogue has no contracts")
  }
  const contracts = raw.contracts.map(toContract)
  const ids = new Set<string>()
  for (const contract of contracts) {
    if (ids.has(contract.contractId)) {
      throw new Error(`duplicate verification contract id ${contract.contractId}`)
    }
    ids.add(contract.contractId)
    if (contract.implementations.length === 0) {
      throw new Error(`contract ${contract.contractId} names no real implementation`)
    }
  }
  if (path === CONTRACT_CATALOG_PATH) _catalog = contracts
  return contracts
}

/** Resolve the contract for a finding type, or undefined when unsupported. */
export function verificationContractFor(
  findingType: string | undefined,
  implementation: Implementation,
): VerificationContract | undefined {
  if (!findingType) return undefined
  let contracts: VerificationContract[]
  try {
    contracts = loadVerificationContracts()
  } catch {
    // A malformed/missing catalogue means no supported category: fail closed.
    return undefined
  }
  const wanted = normalise(findingType)
  return contracts.find(
    (contract) =>
      contract.implementations.includes(implementation) &&
      [contract.category, ...contract.aliases].map(normalise).includes(wanted),
  )
}

/** Every proof status the catalogue recognises, for parity tests. */
export function catalogProofStatuses(): string[] {
  const raw = JSON.parse(readFileSync(CONTRACT_CATALOG_PATH, "utf-8")) as {
    proof_statuses?: string[]
  }
  return raw.proof_statuses ?? []
}

/**
 * Explain why a claimed contract pass is not this contract's pass.
 *
 * Promotion must not accept an id without the verifier/version that actually
 * ran: a mismatched version is a different procedure and a bare id is a claim.
 */
export function contractProvenanceError(
  contract: VerificationContract | undefined,
  claimed: { verifierId?: string; verifierVersion?: string; contractVersion?: string },
): string | undefined {
  if (!contract) return "no versioned verification contract was supplied"
  if (claimed.verifierId !== contract.verifierId) {
    return `verifier ${claimed.verifierId ?? "unknown"} did not run contract ${contract.contractId}`
  }
  if (claimed.verifierVersion !== contract.verifierVersion) {
    return `verifier version ${claimed.verifierVersion ?? "unknown"} is not ${contract.verifierVersion}`
  }
  if (claimed.contractVersion !== contract.version) {
    return `contract version ${claimed.contractVersion ?? "unknown"} is not ${contract.version}`
  }
  return undefined
}

/** The six canonical values, spelled the same as the Python enum. */
export const CANONICAL_PROOF_STATUSES = [
  ProofStatus.SUSPECTED,
  ProofStatus.REPRODUCED,
  ProofStatus.NOT_REPRODUCED,
  ProofStatus.INCONCLUSIVE,
  ProofStatus.UNSUPPORTED,
  ProofStatus.BLOCKED,
] as const
