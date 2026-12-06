import { describe, expect, test, mock } from "bun:test"
import { FindingAnalyzer } from "../../../src/argus/engagement/finding-analyzer"
import type { FindingAnalysis } from "../../../src/argus/shared/types"

function makeMockStore() {
  const analyses = new Map<string, FindingAnalysis>()
  return {
    getValidAnalysis: (id: string) => analyses.get(id) ?? null,
    saveFindingAnalysis: (a: FindingAnalysis) => { analyses.set(a.findingId, a) },
  }
}

describe("FindingAnalyzer", () => {
  test("returns cached analysis if valid", async () => {
    const store = makeMockStore()
    const cached: FindingAnalysis = {
      findingId: "find-1",
      explanation: "Cached explanation",
      impact: ["impact1"],
      remediation: ["fix1"],
      model: "test",
      generatedAt: Date.now(),
      findingUpdatedAt: Date.now(),
    }
    store.saveFindingAnalysis(cached)
    const analyzer = new FindingAnalyzer(store as any, {} as any)
    const result = await analyzer.analyze({
      id: "find-1", title: "Test", severity: 2, confidence: 2,
      description: "desc", tool: "nuclei", phase: "phase-1",
    }, [])
    expect(result).not.toBeNull()
    expect(result!.explanation).toBe("Cached explanation")
  })

  test("returns null if LLM client missing", async () => {
    const store = makeMockStore()
    const analyzer = new FindingAnalyzer(store as any)
    const result = await analyzer.analyze({
      id: "find-2", title: "Test", severity: 2, confidence: 2,
      description: "desc", tool: "nuclei", phase: "phase-1",
    }, [])
    expect(result).toBeNull()
  })

  test("returns LLM analysis response when client is configured", async () => {
    const store = makeMockStore()
    const mockClient = {
      complete: mock(async () => ({
        text: JSON.stringify({
          explanation: "Real analysis",
          impact: ["impact1"],
          remediation: ["fix1"],
        }),
      })),
    }
    const analyzer = new FindingAnalyzer(store as any, mockClient as any)
    const result = await analyzer.analyze({
      id: "find-3", title: "Test", severity: 2, confidence: 2,
      description: "desc", tool: "nuclei", phase: "phase-1",
      updated_at: new Date().toISOString(),
    }, [])

    expect(result).not.toBeNull()
    expect(typeof result!.explanation).toBe("string")
  })

  test("returns null when llmClient is undefined and no cached analysis", async () => {
    const store = makeMockStore()
    const analyzer = new FindingAnalyzer(store as any)
    const result = await analyzer.analyze({
      id: "find-4", title: "Test", severity: 2, confidence: 2,
      description: "desc", tool: "nuclei", phase: "phase-1",
    }, [])
    expect(result).toBeNull()
  })

  test("getCachedAnalysis delegates to store", async () => {
    const store = makeMockStore()
    const analyzer = new FindingAnalyzer(store as any)
    const result = await analyzer.getCachedAnalysis("nonexistent")
    expect(result).toBeNull()
  })

  describe("LLM response parsing", () => {
    const finding = {
      id: "find-parse", title: "Test", severity: 2, confidence: 2,
      description: "desc", tool: "nuclei", phase: "phase-1",
    }

    async function analyzeResponse(text: string) {
      const store = makeMockStore()
      const client = { complete: mock(async () => ({ text })) }
      const analyzer = new FindingAnalyzer(store as any, client as any)
      const result = await analyzer.analyze(finding, [])
      expect(result).not.toBeNull()
      return result!
    }

    test("extracts JSON from a fenced block surrounded by prose", async () => {
      const result = await analyzeResponse(
        "Here is the analysis:\n```json\n" +
        JSON.stringify({ explanation: "Fenced analysis", impact: ["i"], remediation: ["r"] }) +
        "\n```\nHope that helps.",
      )
      expect(result.explanation).toBe("Fenced analysis")
      expect(result.impact).toEqual(["i"])
    })

    test("skips a brace group in prose and parses the object after it", async () => {
      const result = await analyzeResponse(
        "Note {see below}. The result is " +
        JSON.stringify({ explanation: "Real analysis", impact: ["i"], remediation: ["r"] }),
      )
      expect(result.explanation).toBe("Real analysis")
      expect(result.impact).toEqual(["i"])
    })

    test("ignores braces and escaped quotes inside string values", async () => {
      const result = await analyzeResponse(
        JSON.stringify({
          explanation: 'Uses {braces} and "quotes" safely',
          impact: ["i"],
          remediation: ["r"],
        }),
      )
      expect(result.explanation).toBe('Uses {braces} and "quotes" safely')
    })

    test("prefers the analysis object over a references-only object that precedes it", async () => {
      const result = await analyzeResponse(
        "First:\n```json\n" + JSON.stringify({ references: ["https://stale"] }) + "\n```\n" +
        "Second:\n```json\n" + JSON.stringify({
          explanation: "Analysis object", impact: ["i"], remediation: ["r"], references: ["https://real"],
        }) + "\n```",
      )
      expect(result.explanation).toBe("Analysis object")
      expect(result.references).toEqual(["https://real"])
    })

    test("falls back to salvage fields for truncated JSON", async () => {
      const result = await analyzeResponse('{"explanation": "Half-written analys')
      expect(result.explanation).toContain("Half-written analys")
      expect(result.impact).toEqual(["Unable to parse structured analysis from LLM response"])
      expect(result.remediation).toEqual(["Review the raw LLM output for guidance"])
    })

    test("drops a blank references array and filters non-string list entries", async () => {
      const result = await analyzeResponse(
        JSON.stringify({ explanation: "ok", impact: ["i", 7], remediation: ["r"], references: [] }),
      )
      expect(result.impact).toEqual(["i"])
      expect(result.references).toBeUndefined()
    })
  })
})
