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

  test("shows plan influence and why a role received no library skill", () => {
    const text = formatAutoBrief(
      {
        spec_recall: {
          available: true,
          applicable_count: 1,
          candidates: [{ experience_id: "exp-6-3", applicable: true }],
        },
        incremental_intelligence: {
          available: true,
          authorized: true,
          recommendations: [{ intelligence_id: "ii-1" }],
          avoid: [],
        },
        ctf: { tracked: false },
        hypotheses: [],
      },
      {
        guidance: "",
        refs: [],
        role: "code-refactor",
        reason: "role code-refactor does not receive Argus security library skills; only filesystem skills are available",
        not_selected: [],
      },
    )
    expect(text).toBeDefined()
    expect(text).toContain("### Skill selection")
    expect(text).toContain("role: code-refactor; no library skill loaded")
    expect(text).toContain("### Plan influence")
    expect(text).toContain("SPEC recall: 1 applicable experience(s) influenced suggested todos (exp-6-3)")
    expect(text).toContain("Incremental Intelligence: 1 recommendation(s)")
    expect(text).toContain("Skills: none selected for role code-refactor")
  })

  test("never presents a bounded activation excerpt as the complete loaded skill", () => {
    const text = formatAutoBrief(
      {
        activation: {
          skill_id: "ctf-demo--solve-challenge",
          loaded: true,
          role: "authority-coordinator",
          selection_reason: "matches ctf objective",
          instructions_excerpt: "short bounded excerpt",
        },
        spec_recall: {},
        ctf: { tracked: false },
        hypotheses: [],
      },
      { guidance: "", refs: [], role: "authority-coordinator", reason: "selected by the brief" },
    )
    expect(text).toBeDefined()
    expect(text).toContain("selected skill: ctf-demo--solve-challenge (activation receipt recorded; excerpt only)")
    expect(text).toContain("the short excerpt below is not the full skill; call the skill tool")
    expect(text).toContain("Selected skill: ctf-demo--solve-challenge (activation recorded; full content requires the skill tool)")
  })

  test("shows excluded candidates when a relevant skill was blocked by role policy", () => {
    const text = formatAutoBrief(
      { spec_recall: {}, ctf: { tracked: false }, hypotheses: [] },
      {
        guidance: "",
        refs: [],
        role: "attacker",
        reason: "no skill allowed for role attacker; 1 relevant candidate(s) excluded by role policy",
        not_selected: [{ id: "reporting-demo--write-report", reason: "outside role attacker permitted skill phases" }],
      },
    )
    expect(text).toBeDefined()
    expect(text).toContain("not selected: reporting-demo--write-report")
  })

  test("shows supervision activity and stagnation reasons", () => {
    const text = formatAutoBrief({
      evaluation: {
        detected: true,
        reasons: ["no material progress", "repeated failed tool"],
        activity_count: 4,
        material_progress_count: 0,
        recommended_action: "replan",
      },
      spec_recall: {},
      ctf: { tracked: false },
      hypotheses: [],
    })
    expect(text).toBeDefined()
    expect(text).toContain("### Supervision")
    expect(text).toContain("stagnation detected: no material progress; repeated failed tool")
    expect(text).toContain("activity: 4 event(s), 0 material progress event(s)")
    expect(text).toContain("recommended action: replan")
  })

  test("shows verification status and completion gate gaps", () => {
    const text = formatAutoBrief({
      verification: {
        available: true,
        total: 2,
        verified: 0,
        unverified: 2,
        confirmed_claims: 1,
        failed: 1,
        unverified_findings: [
          { id: "f-1", title: "SQL injection", severity: "HIGH", reason: "no persisted verification result" },
        ],
      },
      completion: {
        available: true,
        complete: false,
        status: "COMPLETED_WITH_GAPS",
        gaps: ["verification not attempted: 0 of 2 finding(s) tested", "assessment goal still open"],
      },
      spec_recall: {},
      ctf: { tracked: false },
      hypotheses: [],
    })
    expect(text).toBeDefined()
    expect(text).toContain("### Verification status")
    expect(text).toContain("findings: 2 total, 0 verified, 2 unverified")
    expect(text).toContain("confirmed claims without persisted proof: 1")
    expect(text).toContain("unverified: f-1 SQL injection (HIGH)")
    expect(text).toContain("pass finding_id")
    expect(text).toContain("### Completion gate")
    expect(text).toContain("status: COMPLETED_WITH_GAPS")
    expect(text).toContain("gap: verification not attempted: 0 of 2 finding(s) tested")
    expect(text).toContain("do not claim the engagement is complete while gaps remain")
  })

  test("does not show a completion warning when verified", () => {
    const text = formatAutoBrief({
      verification: { available: true, total: 1, verified: 1, unverified: 0 },
      completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      spec_recall: {},
      ctf: { tracked: false },
      hypotheses: [],
    })
    expect(text).toBeDefined()
    expect(text).toContain("status: COMPLETED")
    expect(text).not.toContain("do not claim the engagement is complete")
  })
})
