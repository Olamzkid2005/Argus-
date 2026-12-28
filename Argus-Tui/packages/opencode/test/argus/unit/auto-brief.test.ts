import { describe, expect, test } from "bun:test"
import { formatAutoBrief } from "../../../src/argus/prompt/auto-brief"

describe("automatic pre-recon intelligence brief", () => {
  test("formats SPEC recall, CTF flag format and skill guidance", () => {
    const text = formatAutoBrief(
      {
        spec_recall: { packet: "Prior findings on partner export endpoints." },
        ctf: {
          tracked: true,
          objective: "find the 4 flags in this public lab",
          flag_format: "flag{...}",
          total_flags: 4,
          captured_flags: 0,
        },
        hypotheses: [{ description: "Check /api/partner/v1/export for partner id leaks" }],
      },
      { guidance: "Use tenant-scoped object ids when comparing responses." },
    )
    expect(text).toBeDefined()
    expect(text).toContain("Automatic pre-recon intelligence")
    expect(text).toContain("Prior findings on partner export endpoints.")
    expect(text).toContain("flag_format".replace("_", " "))
    expect(text).toContain("flag{...}")
    expect(text).toContain("Use tenant-scoped object ids")
    expect(text).toContain("Check /api/partner/v1/export")
  })

  test("formats outstanding hypotheses from the graph block", () => {
    const text = formatAutoBrief({
      graph: {
        hypotheses: [{ description: "Check object id scoping on /records/{id}" }],
      },
    })
    expect(text).toBeDefined()
    expect(text).toContain("Outstanding hypotheses")
    expect(text).toContain("Check object id scoping")
  })

  test("returns undefined when the brief has nothing to add", () => {
    expect(formatAutoBrief({ spec_recall: {}, ctf: { tracked: false }, hypotheses: [] })).toBeUndefined()
  })
})
