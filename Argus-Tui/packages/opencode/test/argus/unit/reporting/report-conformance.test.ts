/**
 * Phase 11 / P-H: cross-format report consistency + SARIF 2.1.0 conformance.
 *
 * Every supported format is produced by `ReportGenerator` from the same
 * canonical `NormalizedFinding[]` via `generate()`. This suite pins what each
 * format is *meant* to carry, so agreement is semantic — not byte equality,
 * which would be a worse contract (Markdown escapes, HTML sorts by severity,
 * JSON preserves input order, SARIF groups by rule).
 *
 * Format contracts asserted here:
 * - JSON:    verbatim canonical model (findings + summary + proof ledger).
 * - Markdown:human-readable; severity-sorted findings, proof per finding.
 * - HTML:    human-readable; severity-sorted findings, proof ledger summary.
 * - SARIF:   machine-readable; one run, stable rule ids, `properties`
 *            carry findingId/proofStatus/evidence; must be schema-valid.
 *
 * Intentional omissions (parity NOT expected):
 * - SARIF `level` collapses the five severities to three levels
 *   (error/warning/note); the exact severity survives only in JSON/Markdown.
 * - SARIF uses the engagement target as the artifact uri for every finding;
 *   the per-finding `url` is carried by JSON and Markdown, not HTML/SARIF.
 * - `confidence` is shown in JSON/Markdown but not HTML/SARIF per-finding.
 * - Markdown's summary omits INFO (it is still in Total Findings/JSON).
 */

import { describe, expect, test } from "bun:test"
import { readFileSync } from "fs"
import { join } from "path"

import Ajv from "ajv"
import addFormats from "ajv-formats"

import { ReportGenerator } from "../../../../src/argus/reporting/generator"
import type { ReportContentOptions } from "../../../../src/argus/reporting/types"
import { Confidence, ProofStatus, Severity } from "../../../../src/argus/shared/types"
import type { NormalizedFinding, VerificationResult } from "../../../../src/argus/shared/types"

const ENGAGEMENT_ID = "eng-ph-conformance"
const TARGET = "https://example.com"
const WORKFLOW = "assessment"
const SEVERITY_NAMES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const

// --- SARIF 2.1.0 schema validation ---------------------------------------
// `unicodeRegExp: false`: the official schema's `language` pattern
// ('^[a-zA-Z]{2}|^[a-zA-Z]{2}-[a-zA-Z]{2}]?$') is an upstream typo that only
// compiles as a non-Unicode RegExp. Formats are still checked (uri, date-time).
const sarifSchema = JSON.parse(
  readFileSync(join(import.meta.dir, "fixtures", "sarif-schema-2.1.0.json"), "utf8"),
)
const ajv = new Ajv({ strict: false, allErrors: true, unicodeRegExp: false, logger: false })
addFormats(ajv)
const validateSarif = ajv.compile(sarifSchema)

interface SarifDocument {
  $schema: string
  version: string
  runs: Array<{
    automationDetails: { id: string }
    tool: { driver: { name: string; version: string; rules: Array<{ id: string; shortDescription: { text: string }; fullDescription: { text: string }; helpUri?: string }> } }
    properties: Record<string, any>
    results: Array<Record<string, any>>
  }>
}

function expectValidSarif(sarifText: string): SarifDocument {
  const doc = JSON.parse(sarifText) as SarifDocument
  const valid = validateSarif(doc)
  if (!valid) {
    throw new Error(
      `SARIF 2.1.0 schema validation failed:\n${JSON.stringify(validateSarif.errors, null, 2)}`,
    )
  }
  expect(doc.$schema).toBe(
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos01/schemas/sarif-schema-2.1.0.json",
  )
  expect(doc.version).toBe("2.1.0")
  return doc
}

// --- canonical fixture ----------------------------------------------------

const CANARY_BEARER = "canary-bearer-ph-001"
const CANARY_PASSWORD = "canary-password-ph-001"
const CANARY_AWS = "AKIAIOSFODNN7EXAMPLE"

function verified(
  proofStatus: ProofStatus,
  overrides: Partial<VerificationResult> = {},
): VerificationResult {
  return {
    passed: proofStatus === ProofStatus.REPRODUCED,
    proofStatus,
    confidence: 0.9,
    summary: "Verifier summary",
    verifier: "browser-xss",
    verifiedAt: "2026-01-01T00:00:00.000Z",
    controls: [{ kind: "control-request", description: "Same request without payload" }],
    ...overrides,
  }
}

function baseFinding(overrides: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return {
    id: "base-1",
    title: "Base finding",
    severity: Severity.MEDIUM,
    confidence: Confidence.HIGH,
    status: "CONFIRMED",
    description: "Base description",
    tool: "test-tool",
    phase: "scan",
    created_at: "2026-01-01T00:00:00.000Z",
    updated_at: "2026-01-01T00:00:00.000Z",
    ...overrides,
  }
}

/**
 * One canonical assessment exercising every field each format is meant to
 * carry: distinct ids, five severity levels, three proof statuses, two
 * assets (targets via urls), evidence packages, references, and canaries.
 * The last finding omits every optional field and carries a malformed
 * (out-of-range) severity.
 */
function canonicalFindings(): NormalizedFinding[] {
  return [
    {
      id: "crit-reproduced",
      title: "Reflected XSS leaks Authorization: Bearer " + CANARY_BEARER,
      severity: Severity.CRITICAL,
      confidence: Confidence.VERIFIED,
      status: "CONFIRMED",
      description: "Reflected payload returned with password=" + CANARY_PASSWORD,
      subtype: "xss-reflected",
      cwe: "CWE-79",
      owasp: "A03:2021",
      remediation: "Encode output; rotate AKIAIOSFODNN7EXAMPLE",
      tool: "dalfox-ph",
      phase: "scan",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
      url: "https://example.com/search?q=ph",
      verificationResult: verified(ProofStatus.REPRODUCED, {
        summary: "Payload executed with Authorization: Bearer " + CANARY_BEARER,
        controls: [
          {
            kind: "control-request",
            description: "Same request without AKIAIOSFODNN7EXAMPLE",
            outcome: "control clean",
          },
        ],
      }),
    },
    {
      id: "high-suspected",
      title: "SQL injection suspected",
      severity: Severity.HIGH,
      confidence: Confidence.MEDIUM,
      status: "PENDING",
      description: "Boolean-based payloads differ",
      cwe: "CWE-89",
      tool: "sqlmap-ph",
      phase: "scan",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
      url: "https://example.com/item?id=1",
      verificationResult: verified(ProofStatus.SUSPECTED, { confidence: 0.5 }),
    },
    {
      id: "med-not-reproduced",
      title: "CSRF token missing on state change",
      severity: Severity.MEDIUM,
      confidence: Confidence.LOW,
      status: "PENDING",
      description: "POST accepted without token in one attempt",
      subtype: "csrf-missing",
      tool: "csrf-checker-ph",
      phase: "exploit",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
      verificationResult: verified(ProofStatus.NOT_REPRODUCED, { passed: false }),
    },
    {
      id: "low-unverified",
      title: "Verbose error page",
      severity: Severity.LOW,
      confidence: Confidence.INFORMATIONAL,
      status: "PENDING",
      description: "Stack trace reflected",
      tool: "httpx-ph",
      phase: "recon",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
    },
    {
      id: "info-minimal",
      title: "Security headers absent",
      severity: Severity.INFO,
      confidence: Confidence.INFORMATIONAL,
      status: "PENDING",
      description: "",
      tool: "headers-ph",
      phase: "recon",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
    },
    // Malformed edge case: out-of-range severity and confidence. Every
    // format must coerce them identically (INFO / INFORMATIONAL), the
    // finding must still be counted, and JSON rows must carry the coerced
    // values rather than the raw malformed ones.
    baseFinding({
      id: "malformed-severity",
      severity: 99 as Severity,
      confidence: 99 as Confidence,
      title: "Malformed severity finding",
      tool: "weird-tool",
    }),
  ]
}

function canonicalOptions(): ReportContentOptions {
  return {
    coverageGaps: ["post-exploitation was skipped"],
    evidenceByFinding: {
      "crit-reproduced": [
        {
          packageId: "pkg-crit",
          packageHash: "hash-crit-1",
          createdAt: 1,
          artifacts: [
            { id: "a1", path: "requests/crit.txt", type: "request", sizeBytes: 111 },
            { id: "a2", path: "responses/crit.txt", type: "response", sizeBytes: 222 },
          ],
        },
      ],
      "high-suspected": [
        {
          packageId: "pkg-high",
          packageHash: "hash-high-1",
          createdAt: 2,
          artifacts: [{ id: "a3", path: "requests/high.txt", type: "request", sizeBytes: 33 }],
        },
      ],
    },
  }
}

const EXPECTED_SEVERITY_COUNTS: Record<string, number> = {
  CRITICAL: 1,
  HIGH: 1,
  MEDIUM: 1,
  LOW: 1,
  INFO: 2, // info-minimal + malformed-severity (coerced identically everywhere)
}

// Expected SARIF level per finding id (Severity >=3 error, >=1 warning, else note;
// malformed 99 coerces to INFO so `note` — the point is every format agrees).
const EXPECTED_SARIF_LEVEL: Record<string, string> = {
  "crit-reproduced": "error",
  "high-suspected": "error",
  "med-not-reproduced": "warning",
  "low-unverified": "warning",
  "info-minimal": "note",
  "malformed-severity": "note",
}

function allFormats(findings: NormalizedFinding[], options: ReportContentOptions) {
  const generator = new ReportGenerator()
  generator.setAnalyses([
    {
      findingId: "crit-reproduced",
      explanation: "Header says Authorization: Bearer " + CANARY_BEARER,
      impact: ["api_key=" + CANARY_PASSWORD + " could be abused"],
      remediation: ["Rotate AKIAIOSFODNN7EXAMPLE"],
      model: "ph-test-model",
      generatedAt: 1,
      findingUpdatedAt: 1,
    },
  ])
  return {
    markdown: generator.generateMarkdown(findings, ENGAGEMENT_ID, TARGET, WORKFLOW, options),
    json: JSON.parse(generator.generateJSON(findings, ENGAGEMENT_ID, TARGET, WORKFLOW, options)),
    html: generator.generateHTML(findings, ENGAGEMENT_ID, TARGET, WORKFLOW, options),
    sarifText: generator.generateSARIF(findings, ENGAGEMENT_ID, TARGET, WORKFLOW, options),
  }
}

// --- cross-format semantic consistency ------------------------------------

describe("P-H cross-format report consistency", () => {
  const findings = canonicalFindings()
  const options = canonicalOptions()
  const { markdown, json, html, sarifText } = allFormats(findings, options)
  const sarif = JSON.parse(sarifText) as SarifDocument
  const sarifResults: any[] = sarif.runs[0].results
  const sarifById = new Map(sarifResults.map((r: any) => [r.properties.findingId, r]))

  test("every format carries the same finding identities and counts, with no duplicates", () => {
    const expectedIds = findings.map((f) => f.id)
    // JSON: canonical order and identities.
    expect(json.engagementId).toBe(ENGAGEMENT_ID)
    expect(json.target).toBe(TARGET)
    expect(json.workflow).toBe(WORKFLOW)
    expect(json.findings.map((f: any) => f.id)).toEqual(expectedIds)
    expect(json.summary.totalFindings).toBe(expectedIds.length)
    // SARIF: same ids via properties.findingId, each exactly once.
    expect(sarifResults).toHaveLength(expectedIds.length)
    expect(sarifResults.map((r: any) => r.properties.findingId).sort()).toEqual([...expectedIds].sort())
    // Markdown/HTML: each finding appears exactly once, located by its
    // unique tool marker (titles are redacted/escaped differently per format).
    for (const f of findings) {
      expect(markdown.split(`- **Tool:** ${f.tool}`).length - 1).toBe(1)
      expect(html.split(`>${f.tool}</span>`).length - 1).toBe(1)
    }
    expect(html).toContain("Reflected XSS leaks Authorization: Bearer __REDACTED__")
    expect(markdown).toContain("Reflected XSS leaks Authorization: Bearer \\_\\_REDACTED\\_\\_")
    expect(markdown).toContain(`Total Findings: ${expectedIds.length}`)
    expect(html).toContain(`Total Findings:</strong> ${expectedIds.length}`)
    expect(html).toContain(`<strong>Engagement:</strong> ${ENGAGEMENT_ID}`)
    expect(html).toContain(`<strong>Target:</strong> ${TARGET}`)
  })

  test("JSON summary severity counts match the canonical fixture", () => {
    expect(json.summary.bySeverity).toEqual(EXPECTED_SEVERITY_COUNTS)
  })

  test("Markdown and HTML summary counts agree with JSON", () => {
    // Markdown prints CRITICAL/HIGH/MEDIUM/LOW (INFO is intentionally omitted
    // from the summary list — it is still counted in Total Findings).
    expect(markdown).toContain(`- Critical: ${EXPECTED_SEVERITY_COUNTS.CRITICAL}`)
    expect(markdown).toContain(`- High: ${EXPECTED_SEVERITY_COUNTS.HIGH}`)
    expect(markdown).toContain(`- Medium: ${EXPECTED_SEVERITY_COUNTS.MEDIUM}`)
    expect(markdown).toContain(`- Low: ${EXPECTED_SEVERITY_COUNTS.LOW}`)
    // HTML template substitutes all five counts into severity stat cards.
    for (const name of SEVERITY_NAMES) {
      expect(html).toContain(`severity-${name}">${EXPECTED_SEVERITY_COUNTS[name]}`)
    }
  })

  test("per-finding severity agrees across Markdown, HTML and SARIF", () => {
    const severityOf = (id: string) =>
      SEVERITY_NAMES[findings.find((f) => f.id === id)!.severity as number] ?? "INFO"
    for (const f of findings) {
      const name = severityOf(f.id)
      // SARIF level is the agreed coercion for every format.
      expect(sarifById.get(f.id)?.level).toBe(EXPECTED_SARIF_LEVEL[f.id])
      expect(markdownSection(markdown, f.tool)).toContain(`- **Severity:** ${name}`)
      expect(html).toContain(`badge-${name.toLowerCase()}`)
    }
    // The malformed severity must coerce identically — never HIGH in one
    // format and INFO in another — and the JSON row carries the coercion.
    expect(sarifById.get("malformed-severity")?.level).toBe("note")
    expect(json.summary.bySeverity.INFO).toBe(EXPECTED_SEVERITY_COUNTS.INFO)
    const malformed = json.findings.find((f: any) => f.id === "malformed-severity")
    expect(malformed.severity).toBe(Severity.INFO)
    expect(malformed.confidence).toBe(Confidence.INFORMATIONAL)
    expect(html).toContain('class="finding severity-0"')
  })

  test("per-finding confidence agrees where represented (JSON + Markdown)", () => {
    const confidenceOf = (id: string) => {
      const c = findings.find((f) => f.id === id)!.confidence as number
      return ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "VERIFIED", "CONFIRMED"][c] ?? "INFORMATIONAL"
    }
    for (const f of findings) {
      const byId = json.findings.find((x: any) => x.id === f.id)
      // JSON carries the coerced enum value, not the raw malformed value
      // (the malformed 99 coerces to INFORMATIONAL = 0, like every format).
      const raw = Number(f.confidence)
      const coerced = raw >= 0 && raw <= 5 && Number.isInteger(raw) ? raw : Confidence.INFORMATIONAL
      expect(byId.confidence).toBe(coerced)
      expect(markdownSection(markdown, f.tool)).toContain(`- **Confidence:** ${confidenceOf(f.id)}`)
    }
  })

  test("proof and verification status agree across JSON, Markdown, HTML and SARIF", () => {
    const expectedProof: Record<string, string> = {
      "crit-reproduced": "reproduced",
      "high-suspected": "suspected",
      "med-not-reproduced": "not_reproduced",
      "low-unverified": "unverified",
      "info-minimal": "unverified",
      "malformed-severity": "unverified",
    }
    for (const f of findings) {
      const entry = json.summary.proof.entries.find((e: any) => e.findingId === f.id)
      expect(entry.proofStatus).toBe(expectedProof[f.id])
      expect(sarifById.get(f.id)?.properties.proofStatus).toBe(expectedProof[f.id])
      const human = expectedProof[f.id].replace(/_/g, " ")
      expect(markdownSection(markdown, f.tool)).toContain(`- **Proof:** ${human}`)
      expect(html).toContain(`Proof: ${human}`)
    }
    expect(json.summary.proof.reproducedFindingIds).toEqual(["crit-reproduced"])
    expect(sarif.runs[0].properties.reproducedFindingIds).toEqual(["crit-reproduced"])
    expect(sarif.runs[0].properties.proofByStatus).toEqual(json.summary.proof.byProofStatus)
    expect(sarif.runs[0].properties.coverageGaps).toEqual(["post-exploitation was skipped"])
    expect(markdown).toContain("post-exploitation was skipped")
    expect(html).toContain("post-exploitation was skipped")
  })

  test("evidence references agree across JSON, Markdown, HTML and SARIF", () => {
    // JSON proof ledger carries hashes.
    const crit = json.summary.proof.entries.find((e: any) => e.findingId === "crit-reproduced")
    expect(crit.evidencePackages).toBe(1)
    expect(crit.evidenceArtifacts).toBe(2)
    expect(crit.evidencePackageHashes).toEqual(["hash-crit-1"])
    // Markdown shows package + artifact paths.
    expect(markdown).toContain("hash-crit-1")
    expect(markdown).toContain("requests/crit.txt (request, 111 bytes)")
    expect(markdown).toContain("responses/crit.txt (response, 222 bytes)")
    // HTML shows hashes and paths.
    expect(html).toContain("hash-crit-1")
    expect(html).toContain("requests/crit.txt")
    expect(html).toContain("responses/crit.txt")
    // SARIF preserves them in properties.
    const sarifCrit = sarifById.get("crit-reproduced")
    expect(sarifCrit.properties.evidencePackages).toBe(1)
    expect(sarifCrit.properties.evidenceArtifacts).toBe(2)
    expect(sarifCrit.properties.evidencePackageHashes).toEqual(["hash-crit-1"])
    expect(sarifCrit.properties.evidence).toEqual([
      { packageHash: "hash-crit-1", path: "requests/crit.txt", type: "request", sizeBytes: 111 },
      { packageHash: "hash-crit-1", path: "responses/crit.txt", type: "response", sizeBytes: 222 },
    ])
    // Findings without evidence report zero, never fabricated packages.
    expect(sarifById.get("low-unverified")?.properties.evidencePackages).toBe(0)
    expect(sarifById.get("low-unverified")?.properties.evidence).toEqual([])
  })

  test("asset associations: finding urls survive in JSON and Markdown", () => {
    const crit = json.findings.find((f: any) => f.id === "crit-reproduced")
    expect(crit.url).toBe("https://example.com/search?q=ph")
    expect(markdown).toContain("https://example.com/search?q=ph")
    const high = json.findings.find((f: any) => f.id === "high-suspected")
    expect(high.url).toBe("https://example.com/item?id=1")
    // Intentional omission: HTML and SARIF do not carry per-finding urls
    // (SARIF uses the engagement target as artifact uri; see SARIF suite).
    const minimal = json.findings.find((f: any) => f.id === "info-minimal")
    expect(minimal.url).toBeUndefined()
  })

  test("assessment metadata agrees where each format carries it", () => {
    expect(markdown).toContain(`**Engagement:** ${ENGAGEMENT_ID}`)
    expect(markdown).toContain(`**Workflow:** ${WORKFLOW}`)
    expect(sarif.runs[0].properties.engagementId).toBe(ENGAGEMENT_ID)
    expect(sarif.runs[0].properties.target).toBe(TARGET)
    expect(sarif.runs[0].properties.workflow).toBe(WORKFLOW)
    expect(sarif.runs[0].automationDetails.id).toBe(`${ENGAGEMENT_ID}/${WORKFLOW}`)
    expect(html).toContain(`<strong>Workflow:</strong> ${WORKFLOW}`)
  })

  test("redaction canaries never appear in any format; redaction markers do", () => {
    for (const output of [markdown, JSON.stringify(json), html, sarifText]) {
      expect(output).not.toContain(CANARY_BEARER)
      expect(output).not.toContain(CANARY_PASSWORD)
      expect(output).not.toContain(CANARY_AWS)
    }
    // Markdown escapes `_`, so the marker appears in escaped form there.
    expect(markdown).toContain("\\_\\_REDACTED\\_\\_")
    expect(JSON.stringify(json)).toContain("__REDACTED_AWS_KEY__")
    expect(sarifText).toContain("__REDACTED__")
    // The caller's finding objects are not mutated by redaction.
    const fresh = canonicalFindings()
    allFormats(fresh, canonicalOptions())
    expect(fresh[0].title).toContain(CANARY_BEARER)
  })

  test("optional fields are omitted, never fabricated with invented values", () => {
    const jsonMinimal = json.findings.find((f: any) => f.id === "info-minimal")
    expect(jsonMinimal.cve).toBeUndefined()
    expect(jsonMinimal.cwe).toBeUndefined()
    expect(jsonMinimal.subtype).toBeUndefined()
    expect(jsonMinimal.verificationResult).toBeUndefined()
    const sarifMinimal = sarifById.get("info-minimal")
    // Absent verification => undefined fields are dropped by JSON.stringify,
    // not emitted as nulls that could be read as real values.
    expect(sarifMinimal.properties.verifier).toBeUndefined()
    expect(sarifMinimal.properties.confidence).toBeUndefined()
    expect(sarifMinimal.properties.verifiedAt).toBeUndefined()
    expect(sarifMinimal.properties.proofStatus).toBe("unverified")
    // Markdown omits absent optional reference lines entirely.
    const section = markdown.slice(markdown.indexOf("Security headers absent"))
    expect(section).not.toContain("- **CVE:**")
    expect(section).not.toContain("- **CWE:**")
    expect(section).not.toContain("- **OWASP:**")
    expect(section).not.toContain("- **Remediation:**")
  })

  test("empty assessment is consistent and lossless across formats", () => {
    const empty = allFormats([], {})
    expect(empty.json.findings).toEqual([])
    expect(empty.json.summary.totalFindings).toBe(0)
    expect(empty.json.summary.bySeverity).toEqual({})
    expect(empty.markdown).toContain("Total Findings: 0")
    expect(empty.html).toContain("Total Findings:</strong> 0")
    const doc = expectValidSarif(empty.sarifText)
    expect(doc.runs[0].results).toEqual([])
    expect(doc.runs[0].tool.driver.rules).toEqual([])
  })
})

/**
 * The Markdown section for one finding: from its `###` heading (which
 * precedes the Severity/Confidence/Proof lines) to the next heading,
 * located via the finding's unique tool marker.
 */
function markdownSection(markdown: string, tool: string): string {
  const marker = `- **Tool:** ${tool}`
  const at = markdown.indexOf(marker)
  expect(at).toBeGreaterThanOrEqual(0)
  const heading = markdown.lastIndexOf("\n### ", at)
  const from = heading === -1 ? 0 : heading + 1
  const next = markdown.indexOf("\n### ", at + marker.length)
  return next === -1 ? markdown.slice(from) : markdown.slice(from, next)
}

// --- SARIF 2.1.0 conformance ----------------------------------------------

describe("P-H SARIF 2.1.0 conformance", () => {
  const findings = canonicalFindings()
  const options = canonicalOptions()
  const { sarifText } = allFormats(findings, options)

  test("canonical fixture output validates against the official SARIF 2.1.0 schema", () => {
    const doc = expectValidSarif(sarifText)
    expect(doc.runs).toHaveLength(1)
    const run = doc.runs[0]
    expect(run.tool.driver.name).toBe("Argus")
    expect(run.results).toHaveLength(findings.length)
  })

  test("every result ruleId resolves to an emitted rule with stable identity", () => {
    const doc = expectValidSarif(sarifText)
    const ruleIds = doc.runs[0].tool.driver.rules.map((r: any) => r.id)
    expect(new Set(ruleIds).size).toBe(ruleIds.length)
    for (const result of doc.runs[0].results) {
      expect(ruleIds).toContain(result.ruleId)
      expect(result.message.text).toBeTruthy()
      const rule = doc.runs[0].tool.driver.rules.find((r: any) => r.id === result.ruleId)
      expect(rule).toBeDefined()
      expect(rule!.shortDescription.text).toBeTruthy()
      expect(rule!.fullDescription.text).toBeTruthy()
    }
    // CWE-keyed findings (no subtype) get a CWE helpUri; subtype-keyed keep subtype text.
    const cweRule = doc.runs[0].tool.driver.rules.find((r: any) => r.id === "CWE-89")
    expect(cweRule).toBeDefined()
    expect(cweRule!.helpUri).toBe("https://cwe.mitre.org/data/definitions/89.html")
    const subtypeRule = doc.runs[0].tool.driver.rules.find((r: any) => r.id === "xss-reflected")
    expect(subtypeRule).toBeTruthy()
  })

  test("artifact locations are valid URIs when a target is supplied", () => {
    const doc = expectValidSarif(sarifText)
    for (const result of doc.runs[0].results) {
      const uri = result.locations[0].physicalLocation.artifactLocation.uri
      expect(uri).toBe(TARGET)
      expect(() => new URL(uri)).not.toThrow()
    }
  })

  test("empty and minimal reports remain schema-valid SARIF", () => {
    const generator = new ReportGenerator()
    expectValidSarif(generator.generateSARIF([], ENGAGEMENT_ID, TARGET, WORKFLOW))
    expectValidSarif(
      generator.generateSARIF(
        [baseFinding({ id: "minimal-1", description: "", subtype: undefined })],
        ENGAGEMENT_ID,
        TARGET,
        WORKFLOW,
      ),
    )
  })

  test("severity mapping is total: every level is a valid SARIF level", () => {
    const generator = new ReportGenerator()
    const probes = [
      baseFinding({ id: "sev-info", severity: Severity.INFO }),
      baseFinding({ id: "sev-low", severity: Severity.LOW }),
      baseFinding({ id: "sev-med", severity: Severity.MEDIUM }),
      baseFinding({ id: "sev-high", severity: Severity.HIGH }),
      baseFinding({ id: "sev-crit", severity: Severity.CRITICAL }),
    ]
    const doc = expectValidSarif(generator.generateSARIF(probes, ENGAGEMENT_ID, TARGET, WORKFLOW))
    const levels = Object.fromEntries(
      doc.runs[0].results.map((r: any) => [r.properties.findingId, r.level]),
    )
    expect(levels).toEqual({
      "sev-info": "note",
      "sev-low": "warning",
      "sev-med": "warning",
      "sev-high": "error",
      "sev-crit": "error",
    })
  })
})
