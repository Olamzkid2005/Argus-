import type { FindingAnalysis } from "../shared/types"
import { redactSecrets } from "../shared/redaction"
import type { IEngagementStore } from "./types"
import { Feature, getFeatureFlags } from "../config/feature-flags"

export interface LlmClient {
  complete(prompt: string, options?: { system?: string; format?: string }): Promise<{ text: string }>
}

export class FindingAnalyzer {
  constructor(
    private store: IEngagementStore,
    private llmClient?: LlmClient,
  ) {}

  async analyze(finding: {
    id: string
    title: string
    severity: number
    confidence: number
    description: string
    cwe?: string
    owasp?: string
    tool: string
    phase: string
    updated_at?: string
  }, evidence: Array<{ type: string; path?: string; content?: string }>): Promise<FindingAnalysis | null> {
    const cached = this.store.getValidAnalysis(finding.id)
    if (cached) return cached

    if (!this.llmClient) return null

    if (!getFeatureFlags().isEnabled(Feature.LLM_FINDING_ANALYSIS)) {
      return {
        findingId: finding.id,
        explanation: "LLM analysis disabled. Enable with `features.llm_finding_analysis: true` in config and configure an LLM provider.",
        impact: ["Enable LLM analysis to see impact assessment"],
        remediation: ["Configure an LLM provider in settings", "Set `features.llm_finding_analysis: true` in config"],
        model: "none",
        generatedAt: Date.now(),
        findingUpdatedAt: finding.updated_at ? new Date(finding.updated_at).getTime() : Date.now(),
      }
    }

    const prompt = this.buildAnalysisPrompt(finding, evidence)
    const response = await this.callLLM(prompt)
    const result: FindingAnalysis = {
      findingId: finding.id,
      explanation: response.explanation,
      impact: response.impact,
      remediation: response.remediation,
      references: response.references,
      model: "llm",
      generatedAt: Date.now(),
      findingUpdatedAt: finding.updated_at ? new Date(finding.updated_at).getTime() : Date.now(),
    }

    this.store.saveFindingAnalysis(result)
    return result
  }

  /**
   * Redact credentials, secrets, tokens, and other sensitive data from text
   * before it enters LLM context. Prevents exfiltration of passwords, API keys,
   * session tokens, cookies, JWTs, private keys, and database connection strings
   * recovered during scanning to third-party LLM providers.
   */
  private _redactSecrets(text: string): string {
    return redactSecrets(text)
  }

  private buildAnalysisPrompt(finding: {
    title: string; severity: number; confidence: number; description: string
    cwe?: string; owasp?: string; tool: string; phase: string
  }, evidence: Array<{ type: string; path?: string; content?: string }>): string {
    const sevLabels = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    const confLabels = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "VERIFIED", "CONFIRMED"]
    const evidenceStr = evidence.length > 0
      ? evidence.map((e) => `[${e.type}] ${e.path || this._redactSecrets(e.content?.slice(0, 500) || "")}`).join("\n")
      : "No evidence artifacts available."

    // Redact secrets from the finding description and evidence before sending to LLM
    const redactedDescription = this._redactSecrets(finding.description)
    const redactedTitle = this._redactSecrets(finding.title)

    return `Analyze this security finding:

Title: ${redactedTitle}
Severity: ${sevLabels[finding.severity] ?? "UNKNOWN"}
Confidence: ${confLabels[finding.confidence] ?? "UNKNOWN"}
CWE: ${finding.cwe ?? "N/A"}
OWASP: ${finding.owasp ?? "N/A"}
Tool: ${finding.tool}
Phase: ${finding.phase}

Description:
${redactedDescription}

Evidence:
${evidenceStr}

Provide a JSON response with:
1. explanation — what the vulnerability is and why it exists (2-3 sentences)
2. impact — array of concrete consequences of exploitation (3-5 items)
3. remediation — array of specific, actionable fix steps (3-5 items)
4. references — array of relevant CWE/OWASP/URL references`
  }

  /** Narrow an unknown parse result to a plain object (arrays excluded). */
  private _isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value)
  }

  /**
   * Index of the `}` balancing the `{` at `start` (braces and quotes inside
   * strings are ignored), or -1 when the object is truncated/unbalanced.
   */
  private _matchingBrace(text: string, start: number): number {
    let depth = 0
    let inString = false
    let escaped = false
    for (let i = start; i < text.length; i++) {
      const ch = text[i]
      if (escaped) {
        escaped = false
        continue
      }
      if (ch === "\\" && inString) {
        escaped = true
        continue
      }
      if (ch === '"') {
        inString = !inString
        continue
      }
      if (inString) continue
      if (ch === "{") depth++
      else if (ch === "}" && --depth === 0) return i
    }
    return -1
  }

  /**
   * Every balanced object in `text`, in order. Scanning continues past a
   * failed candidate, so prose containing a brace group before the real
   * payload (`Note {see below}. {...}`) does not hide it. A truncated tail is
   * returned as-is so the caller's parse fails into salvage.
   */
  private _balancedObjects(text: string): string[] {
    const objects: string[] = []
    let from = 0
    while (from < text.length) {
      const start = text.indexOf("{", from)
      if (start === -1) break
      const end = this._matchingBrace(text, start)
      if (end === -1) {
        objects.push(text.slice(start))
        break
      }
      objects.push(text.slice(start, end + 1))
      from = end + 1
    }
    return objects
  }

  /**
   * Candidate JSON slices to try parsing, in order: balanced objects inside
   * every fenced block (the json_object response format is not enforced by
   * every provider, so code fences and surrounding prose are expected), then
   * balanced objects in the whole text, then the trimmed text itself when no
   * object was found. Duplicates are dropped, so a single fence around the
   * only object yields exactly one candidate.
   */
  private _jsonCandidates(text: string): string[] {
    const ordered: string[] = []
    for (const match of text.matchAll(/```(?:json)?\s*([\s\S]*?)```/g)) {
      ordered.push(...this._balancedObjects(match[1]))
    }
    ordered.push(...this._balancedObjects(text))
    if (ordered.length === 0) ordered.push(text.trim())
    return [...new Set(ordered)]
  }

  private async callLLM(prompt: string): Promise<{
    explanation: string; impact: string[]; remediation: string[]; references?: string[]
  }> {
    if (!this.llmClient) {
      return {
        explanation: "LLM analysis unavailable. No LLM client configured.",
        impact: ["Configure an LLM provider to see impact assessment"],
        remediation: ["Configure an LLM provider in settings"],
      }
    }

    const response = await this.llmClient.complete(prompt, {
      system: "You are a senior security analyst reviewing findings from automated security tools. Your role is to translate raw tool output into clear, actionable analysis for developers.\n\nRules:\n- NEVER invent findings. Only analyze what the tools reported.\n- Base your analysis on the evidence provided.\n- If evidence is insufficient, say so rather than guessing.\n- Reference the specific CWE/OWASP IDs from the finding.\n- Keep remediation actionable — include code snippets where appropriate.\n- Output valid JSON only.",
      format: "json",
    })

    // Try every candidate slice; prefer one carrying analysis fields so a
    // trailing reference-only object cannot win over the real analysis.
    let parsedObj: Record<string, unknown> | null = null
    for (const candidate of this._jsonCandidates(response.text)) {
      let obj: unknown
      try {
        obj = JSON.parse(candidate)
      } catch {
        continue
      }
      if (!this._isRecord(obj)) continue
      const cand = obj
      if (typeof cand.explanation === "string" || Array.isArray(cand.impact) || Array.isArray(cand.remediation)) {
        parsedObj = cand
        break
      }
      parsedObj ??= cand
    }

    try {
      if (!parsedObj) throw new Error("No candidate parsed as JSON")
      // Field-level schema validation: each field is validated independently so a
      // single bad field doesn't discard the entire LLM response.
      const stringList = (v: unknown): string[] =>
        Array.isArray(v) ? v.filter((i): i is string => typeof i === "string") : []
      const explanation = typeof parsedObj.explanation === "string" && parsedObj.explanation.length > 0
        ? parsedObj.explanation
        : response.text.slice(0, 500)
      const impactList = stringList(parsedObj.impact)
      const impact = impactList.length > 0 ? impactList : ["LLM returned malformed impact assessment"]
      const remediationList = stringList(parsedObj.remediation)
      const remediation = remediationList.length > 0 ? remediationList : ["Review raw LLM output for remediation guidance"]
      const referencesList = stringList(parsedObj.references)
      const references = referencesList.length > 0 ? referencesList : undefined
      return { explanation, impact, remediation, references }
    } catch {
      return {
        explanation: response.text.slice(0, 500),
        impact: ["Unable to parse structured analysis from LLM response"],
        remediation: ["Review the raw LLM output for guidance"],
      }
    }
  }

  hasLlmClient(): boolean {
    return this.llmClient !== undefined
  }

  async getCachedAnalysis(findingId: string): Promise<FindingAnalysis | null> {
    return this.store.getValidAnalysis(findingId)
  }
}
