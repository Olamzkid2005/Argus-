/**
 * P6 — versioned verification contracts, TypeScript side.
 *
 * The catalogue is shared with the Python engine. These tests pin that both
 * implementations agree on the contract ids/versions, that a category without a
 * TypeScript implementation resolves to nothing (UNSUPPORTED), and that only a
 * runner-built result with contract provenance can support a verified claim.
 */

import { describe, expect, test } from "bun:test"

import {
  CANONICAL_PROOF_STATUSES,
  catalogProofStatuses,
  contractProvenanceError,
  loadVerificationContracts,
  verificationContractFor,
} from "../../../../src/argus/browser/contracts"
import { verificationResultFrom, verificationResultIsProven } from "../../../../src/argus/browser/proof"
import { Confidence, ProofStatus } from "../../../../src/argus/shared/types"
import type { VerificationResult } from "../../../../src/argus/shared/types"
import type { VerifierResult } from "../../../../src/argus/browser/types"

const sqliContract = verificationContractFor("SQL_INJECTION", "python")
const xssContract = verificationContractFor("xss", "typescript")

const reproduced = (): VerifierResult => ({
  passed: true,
  proofStatus: ProofStatus.REPRODUCED,
  confidence: Confidence.HIGH,
  confidenceScore: 0.9,
  evidence: [],
  summary: "nonce executed in the victim context",
  controls: [
    { kind: "control-request", description: "same request without the payload" },
  ],
})

describe("shared contract catalogue", () => {
  test("loads the shared catalogue and versions every contract", () => {
    const contracts = loadVerificationContracts()

    expect(contracts.length).toBeGreaterThan(0)
    for (const contract of contracts) {
      expect(contract.contractId).toBeTruthy()
      expect(contract.version).toMatch(/^\d+\.\d+\.\d+$/)
      expect(contract.verifierVersion).toMatch(/^\d+\.\d+\.\d+$/)
      expect(contract.implementations.length).toBeGreaterThan(0)
      expect(contract.positiveOracle).toBeTruthy()
      expect(contract.negativeOracle).toBeTruthy()
      expect(contract.requiredEvidence.length).toBeGreaterThan(0)
    }
  })

  test("both proof vocabularies have the same six canonical values", () => {
    expect(catalogProofStatuses()).toEqual([...CANONICAL_PROOF_STATUSES])
    expect(catalogProofStatuses()).toContain(ProofStatus.BLOCKED)
  })

  test("a Python-only category is unsupported in the browser path", () => {
    expect(verificationContractFor("SQL_INJECTION", "typescript")).toBeUndefined()
    expect(verificationContractFor("SQL_INJECTION", "python")).toBeDefined()
  })

  test("a TypeScript category is unsupported on the Python side", () => {
    expect(verificationContractFor("xss", "python")).toBeUndefined()
    expect(verificationContractFor("BOLA", "typescript")).toBeDefined()
  })

  test("an unknown category resolves to nothing, never a placeholder", () => {
    expect(verificationContractFor("BRAND_NEW_TYPE", "typescript")).toBeUndefined()
  })
})

describe("contract provenance", () => {
  test("an id without the verifier and versions that ran is refused", () => {
    expect(
      contractProvenanceError(xssContract, {
        verifierId: xssContract?.verifierId,
        verifierVersion: "0.0.0",
        contractVersion: xssContract?.version,
      }),
    ).toContain("verifier version")

    expect(
      contractProvenanceError(xssContract, {
        verifierId: "someone-else",
        verifierVersion: xssContract?.verifierVersion,
        contractVersion: xssContract?.version,
      }),
    ).toContain("did not run contract")
  })

  test("the exact contract pass is accepted", () => {
    expect(
      contractProvenanceError(xssContract, {
        verifierId: xssContract?.verifierId,
        verifierVersion: xssContract?.verifierVersion,
        contractVersion: xssContract?.version,
      }),
    ).toBeUndefined()
  })
})

describe("stored results carry contract provenance", () => {
  test("verificationResultFrom records the contract and verifier version", () => {
    const stored = verificationResultFrom({
      verifier: "StoredXSSVerifier",
      result: reproduced(),
      contract: xssContract,
    })

    expect(stored.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(stored.contractId).toBe(xssContract?.contractId)
    expect(stored.contractVersion).toBe(xssContract?.version)
    expect(stored.verifierId).toBe(xssContract?.verifierId)
    expect(stored.verifierVersion).toBe(xssContract?.verifierVersion)
    expect(verificationResultIsProven(stored)).toBe(true)
  })

  test("a scanner-shaped result without a contract is not verifier provenance", () => {
    const scannerShaped = {
      passed: true,
      proofStatus: ProofStatus.REPRODUCED,
      confidence: 0.99,
      summary: "scanner says confirmed",
      verifier: "nuclei",
      verifiedAt: new Date().toISOString(),
      controls: [{ kind: "control-request", description: "forged" }],
    } as VerificationResult

    expect(verificationResultIsProven(scannerShaped)).toBe(false)
  })

  test("a bare pass is suspected, never reproduced", () => {
    const stored = verificationResultFrom({
      verifier: "StoredXSSVerifier",
      result: { ...reproduced(), proofStatus: undefined, passed: true },
      contract: xssContract,
    })

    expect(stored.proofStatus).toBe(ProofStatus.SUSPECTED)
    expect(verificationResultIsProven(stored)).toBe(false)
  })
})
