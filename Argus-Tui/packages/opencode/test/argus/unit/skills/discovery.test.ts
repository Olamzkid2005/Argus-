/**
 * Deterministic discovery tests against the real imported library.
 *
 * The point of these tests is not "some skill is returned" — it is that each
 * individual signal the planner relies on (technology, capability, phase,
 * hypothesis, finding, keyword, synonym) actually selects the right area of the
 * library, that the result is stable, and that nothing is returned when the
 * context says nothing.
 */

import { describe, expect, test } from "bun:test"

import { SkillRegistry } from "../../../../src/argus/skills/registry"
import { SkillDiscovery } from "../../../../src/argus/skills/discovery"
import { phaseForCapabilities } from "../../../../src/argus/skills/planner-bridge"
import type { SkillDiscoveryContext } from "../../../../src/argus/skills/types"

const registry = SkillRegistry.load()
const discovery = new SkillDiscovery(registry)

function ids(context: SkillDiscoveryContext): string[] {
  return discovery.discover(context).selected.map((selection) => selection.record.id)
}

describe("skill discovery signals", () => {
  test("exact keyword match selects the matching skill", () => {
    const selected = ids({ target: "corp.local", observations: ["kerberoast attack path"] })
    expect(selected.length).toBeGreaterThan(0)
    expect(selected).toContain("ad-attacks/ad-pentest-full--performing-active-directory-penetration-test")
  })

  test("technology match follows the detected stack", () => {
    const selected = discovery.discover({
      target: "https://api.example.test",
      targetType: "api",
      techStack: ["graphql"],
    }).selected
    expect(selected.length).toBeGreaterThan(0)
    expect(selected.some((selection) => selection.record.technologies.includes("graphql"))).toBe(true)
  })

  test("capability match follows the phase's required capabilities", () => {
    const selected = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      capabilities: ["sqli_detection"],
    }).selected
    expect(selected.length).toBeGreaterThan(0)
    expect(selected.some((selection) => selection.record.relatedCapabilities.includes("sqli_detection"))).toBe(true)
  })

  test("phase relevance selects skills that declare the phase", () => {
    const selected = discovery.discover({
      target: "https://shop.example.test",
      phase: "reporting",
      capabilities: ["report_generation"],
    }).selected
    expect(selected.length).toBeGreaterThan(0)
    expect(selected[0].record.phases).toContain("reporting")
  })

  test("category is derived from the phase and capability, not guessed", () => {
    const selected = discovery.discover({
      target: "https://shop.example.test",
      phase: "reporting",
      capabilities: ["report_generation"],
    }).selected
    expect(selected[0].record.category).toBe("reporting")
  })

  test("hypothesis text can drive discovery", () => {
    const selected = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      hypotheses: [{ description: "The login form may be vulnerable to SQL injection" }],
    }).selected
    expect(selected.length).toBeGreaterThan(0)
    expect(
      selected.some((selection) =>
        selection.record.concepts.includes("sql_injection") || selection.record.keywords.includes("sqli"),
      ),
    ).toBe(true)
  })

  test("findings can drive discovery", () => {
    const selected = discovery.discover({
      target: "https://shop.example.test",
      findings: [{ title: "Reflected cross-site scripting in search parameter", subtype: "xss_reflected" }],
      phase: "vuln_scan",
    }).selected
    expect(selected.length).toBeGreaterThan(0)
    expect(
      selected.some((selection) => selection.record.concepts.includes("xss")),
    ).toBe(true)
  })

  test("synonym expansion matches a related term", () => {
    const result = discovery.discover({
      target: "https://shop.example.test",
      findings: [{ title: "fuzzing harness exposed", subtype: "fuzz" }],
    })
    expect(result.selected.length).toBeGreaterThan(0)
    const usedSynonym = result.selected.some((selection) =>
      selection.signals.some((signal) => signal.name === "synonym"),
    )
    expect(usedSynonym).toBe(true)
  })
})

describe("discovery ranking and safety", () => {
  test("is deterministic across runs", () => {
    const context: SkillDiscoveryContext = {
      target: "https://api.example.test/graphql",
      targetType: "api",
      phase: "api_discovery",
      techStack: ["graphql", "express"],
      capabilities: ["api_probing", "graphql_assessment"],
      findings: [{ title: "GraphQL introspection enabled", subtype: "graphql" }],
    }
    const first = ids(context)
    const second = ids(context)
    expect(first).toEqual(second)
    expect(first.length).toBeGreaterThan(0)
  })

  test("scores are ordered and every selection explains itself", () => {
    const result = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      techStack: ["wordpress"],
      findings: [{ title: "SQL injection in search", subtype: "sqli_reflective" }],
    })
    expect(result.selected.length).toBeGreaterThan(0)
    for (let i = 1; i < result.selected.length; i++) {
      expect(result.selected[i - 1].score).toBeGreaterThanOrEqual(result.selected[i].score)
    }
    for (const selection of result.selected) {
      expect(selection.reason.length).toBeGreaterThan(0)
      expect(selection.reason.length).toBeLessThanOrEqual(240)
      expect(selection.signals.length).toBeGreaterThan(0)
    }
  })

  test("does not return two skills from the same category/cluster", () => {
    const result = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      findings: [
        { title: "SQL injection", subtype: "sqli_reflective" },
        { title: "Cross-site scripting", subtype: "xss_reflected" },
      ],
      maxSkills: 5,
    })
    const clusters = result.selected.map((selection) => `${selection.record.category}::${selection.record.cluster}`)
    expect(new Set(clusters).size).toBe(clusters.length)
  })

  test("honours the maxSkills bound", () => {
    const result = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      techStack: ["wordpress", "graphql", "jwt"],
      maxSkills: 1,
    })
    expect(result.selected.length).toBeLessThanOrEqual(1)
  })

  test("penalises an already-used skill", () => {
    const first = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      findings: [{ title: "SQL injection", subtype: "sqli_reflective" }],
    })
    const top = first.selected[0].record.id
    const second = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      findings: [{ title: "SQL injection", subtype: "sqli_reflective" }],
      usedSkillIds: [top],
    })
    expect(second.selected.map((selection) => selection.record.id)).not.toContain(top)
  })

  test("returns nothing when the context carries no signal", () => {
    expect(ids({})).toEqual([])
    expect(ids({ target: "zzzz", observations: ["qwertyuiop"] })).toEqual([])
  })

  test("only returns ids that exist in the imported index", () => {
    const result = discovery.discover({
      target: "https://shop.example.test",
      phase: "vuln_scan",
      techStack: ["graphql"],
      maxSkills: 5,
    })
    for (const selection of result.selected) {
      expect(registry.get(selection.record.id)).toBeDefined()
    }
  })

  test("works with no LLM at all (no planner or provider is consulted)", () => {
    // Discovery has no LLM parameter and no network dependency; a successful
    // deterministic result with an empty environment proves the offline path.
    const previous = process.env["OPENAI_API_KEY"]
    delete process.env["OPENAI_API_KEY"]
    try {
      expect(ids({ target: "https://x.test", techStack: ["graphql"] }).length).toBeGreaterThan(0)
    } finally {
      if (previous !== undefined) process.env["OPENAI_API_KEY"] = previous
    }
  })
})

describe("planner phase mapping", () => {
  test("maps capabilities onto assessment phases", () => {
    expect(phaseForCapabilities(["web_recon", "port_scanning"])).toBe("recon")
    expect(phaseForCapabilities(["auth_detection"])).toBe("auth_detection")
    expect(phaseForCapabilities(["api_probing"])).toBe("api_discovery")
    expect(phaseForCapabilities(["ai_vulnerability_testing"])).toBe("ai_testing")
    expect(phaseForCapabilities(["finding_verification"])).toBe("verification")
    expect(phaseForCapabilities(["report_generation"])).toBe("reporting")
    expect(phaseForCapabilities(["post_exploitation"])).toBe("post_exploitation")
    expect(phaseForCapabilities(["sqli_detection"])).toBe("vuln_scan")
  })
})
