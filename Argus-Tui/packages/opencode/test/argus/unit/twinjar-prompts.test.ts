/**
 * Twinjar agent instructions: the relevant existing roles know the integration
 * exists, when to use it, how to handle unavailability, and the verification /
 * permission boundaries they must not bypass.
 */
import { describe, expect, test } from "bun:test"
import { readFileSync } from "fs"
import { join } from "path"

function prompt(name: string): string {
  return readFileSync(join(import.meta.dir, "../../../src/agent/prompt", name), "utf8")
}

describe("Twinjar agent prompt integration", () => {
  test("recon explains availability states, pairing, scoping and read-only use", () => {
    const text = prompt("recon.txt")
    expect(text).toContain("Twinjar")
    expect(text).toContain("twinjar_status")
    expect(text).toContain("twinjar_connect_browser")
    expect(text).toContain("twinjar_list_requests")
    expect(text).toContain("twinjar_get_request")
    expect(text).toContain("must not replay requests or compare accounts")
    expect(text).toContain("not installed")
    expect(text).toContain("not configured")
    expect(text).toContain("disabled")
    expect(text).toContain("browser not paired")
    expect(text).toContain("no recorded traffic")
    expect(text).toContain("untrusted data")
    expect(text).toContain("not verified findings")
    expect(text).toContain("[hidden]")
  })

  test("attacker explains scoped replay/comparison, send permissions, GET caution and verification handoff", () => {
    const text = prompt("attacker.txt")
    expect(text).toContain("twinjar_send_request")
    expect(text).toContain("twinjar_compare_accounts")
    expect(text).toContain("engagement binding")
    expect(text).toContain("target scope")
    expect(text).toContain("Nothing / Reads / Anything")
    expect(text).toContain("never try to change or bypass it")
    expect(text).toContain("a GET can change state")
    expect(text).toContain("Do not assume different responses prove a vulnerability")
    expect(text).toContain("never mark them verified yourself")
    expect(text).toContain("not installed")
    expect(text).toContain("unavailable")
  })

  test("verifier requires independent reproduction and approval-gated replay", () => {
    const text = prompt("verifier.txt")
    expect(text).toContain("Twinjar")
    expect(text).toContain("twinjar_compare_accounts")
    expect(text).toContain("require approval")
    expect(text).toContain("Never rely on the attacker's Twinjar output alone")
    expect(text).toContain("different responses are not proof")
    expect(text).toContain("verification_status: observed")
    expect(text).toContain("verified finding")
    expect(text).toContain("send permission")
  })

  test("vuln-scan and coordinator reference Twinjar without duplicating the full workflow", () => {
    const vuln = prompt("vuln-scan.txt")
    expect(vuln).toContain("Twinjar")
    expect(vuln).toContain("Do not replay or compare accounts")
    const coordinator = prompt("authority-coordinator.txt")
    expect(coordinator).toContain("Twinjar")
    expect(coordinator).toContain("remains an observation until the verifier independently reproduces it")
  })
})
