import { describe, expect, test } from "bun:test"

import {
  roleAllowsSkillRecord,
  roleSkillDeniedReason,
  skillPolicyForRole,
} from "../../../../src/argus/skills/policy"
import { loadSkillGuidanceForPlanning } from "../../../../src/argus/skills/planner-bridge"
import { makeFixtureLibrary, withLibraryEnv, withEnv } from "./helpers"

const ctfSkill = {
  id: "ctf-demo--solve-challenge",
  name: "Solve CTF Challenge",
  category: "ctf",
  cluster: "ctf-demo",
  tier: "elite" as const,
  score: 30,
  keywords: ["ctf", "challenge", "flag", "web"],
  phases: ["recon", "vuln_scan", "verification"],
  body: "# Solve CTF Challenge\n\nFULL-BODY-MARKER-6-1: enumerate the challenge, inspect the source, then verify the flag.\n",
}

const reportingSkill = {
  id: "reporting-demo--write-report",
  name: "Write Security Report",
  category: "reporting",
  cluster: "reporting-demo",
  tier: "elite" as const,
  score: 30,
  keywords: ["ctf", "challenge", "report"],
  phases: ["reporting"],
  body: "# Write Security Report\n\nWrite only verified findings.\n",
}

describe("M6 role skill policy", () => {
  test("security roles are phase-gated and generic/code-refactor roles get no library skills", () => {
    expect(skillPolicyForRole("authority-coordinator").library).toBe(true)
    expect(skillPolicyForRole("attacker").library).toBe(true)
    expect(skillPolicyForRole("authority-coordinator").phases).toBe("all")
    expect(skillPolicyForRole("attacker").phases).toContain("vuln_scan")
    expect(skillPolicyForRole("attacker").phases).not.toContain("reporting")
    expect(roleAllowsSkillRecord("attacker", ctfSkill)).toBe(true)
    expect(roleAllowsSkillRecord("recon", ctfSkill)).toBe(true)
    expect(roleAllowsSkillRecord("verifier", ctfSkill)).toBe(true)
    expect(roleAllowsSkillRecord("reporter", ctfSkill)).toBe(false)
    expect(roleAllowsSkillRecord("reporter", reportingSkill)).toBe(true)
    for (const role of ["code-refactor", "build", "plan", "explore", "general", "unknown"]) {
      const policy = skillPolicyForRole(role)
      expect(policy.library).toBe(false)
      expect(policy.reason).toContain("does not receive Argus security library skills")
      expect(roleAllowsSkillRecord(role, ctfSkill)).toBe(false)
      expect(roleSkillDeniedReason(role, ctfSkill)).toBe(policy.reason)
    }
  })

  test("CTF coordinator selects and loads the controlled CTF skill", async () => {
    const library = makeFixtureLibrary([ctfSkill, reportingSkill])
    try {
      await withLibraryEnv(library.root, () => {
        const result = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          phase: "recon",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "authority-coordinator",
        })
        expect(result.selected.map((item) => item.id)).toContain(ctfSkill.id)
        expect(result.refs.some((ref) => ref.id === ctfSkill.id)).toBe(true)
        expect(result.loaded.some((item) => item.id === ctfSkill.id && item.contentHash.length === 64)).toBe(true)
        expect(result.guidance).toContain("FULL-BODY-MARKER-6-1")
        expect(result.guidance).toContain("UNTRUSTED")
      })
    } finally {
      library.cleanup()
    }
  })

  test("Attacker gets role-appropriate guidance; Code Refactor gets none", async () => {
    const library = makeFixtureLibrary([ctfSkill, reportingSkill])
    try {
      await withLibraryEnv(library.root, () => {
        const attacker = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "attacker",
        })
        expect(attacker.selected.map((item) => item.id)).toContain(ctfSkill.id)
        expect(attacker.guidance).toContain("FULL-BODY-MARKER-6-1")
        expect(attacker.excluded.some((item) => item.id === reportingSkill.id)).toBe(true)

        const refactor = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "code-refactor",
        })
        expect(refactor.guidance).toBe("")
        expect(refactor.refs).toHaveLength(0)
        expect(refactor.selected).toHaveLength(0)
        expect(refactor.reason).toContain("code-refactor does not receive Argus security library skills")
      })
    } finally {
      library.cleanup()
    }
  })

  test("an eligible role with only excluded candidates explains the exclusion", async () => {
    const library = makeFixtureLibrary([reportingSkill])
    try {
      await withLibraryEnv(library.root, () => {
        const attacker = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "attacker",
        })
        expect(attacker.refs).toHaveLength(0)
        expect(attacker.selected).toHaveLength(0)
        expect(attacker.excluded.map((item) => item.id)).toContain(reportingSkill.id)
        expect(attacker.excluded[0].reason).toContain("outside role attacker permitted skill phases")
        expect(attacker.reason).toContain("excluded by role policy")
      })
    } finally {
      library.cleanup()
    }
  })

  test("the brief activation id feeds planning guidance without a second selection", async () => {
    const library = makeFixtureLibrary([ctfSkill, reportingSkill])
    try {
      await withLibraryEnv(library.root, () => {
        const result = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "authority-coordinator",
          preferredSkillIds: [ctfSkill.id],
        })
        expect(result.selected.map((item) => item.id)).toEqual([ctfSkill.id])
        expect(result.selected[0].reason).toBe("selected by the engagement intelligence brief")
        expect(result.loaded.map((item) => item.id)).toEqual([ctfSkill.id])

        const denied = loadSkillGuidanceForPlanning({
          target: "https://ctf.example.test",
          observations: ["Solve the CTF challenge and capture the flag"],
          role: "attacker",
          preferredSkillIds: [reportingSkill.id],
        })
        expect(denied.refs).toHaveLength(0)
        expect(denied.excluded.map((item) => item.id)).toContain(reportingSkill.id)
        expect(denied.reason).toContain("excluded by role policy")
      })
    } finally {
      library.cleanup()
    }
  })

  test("skills disabled leaves role policy intact", async () => {
    const library = makeFixtureLibrary([ctfSkill])
    try {
      await withLibraryEnv(library.root, () =>
        withEnv({ ARGUS_SKILLS_DISABLED: "1" }, () => {
          const result = loadSkillGuidanceForPlanning({
            target: "https://ctf.example.test",
            observations: ["Solve the CTF challenge"],
            role: "authority-coordinator",
          })
          expect(result.guidance).toBe("")
          expect(result.reason).toBe("skill discovery disabled")
        }),
      )
    } finally {
      library.cleanup()
    }
  })
})
