/**
 * Radiochron agent instructions: the relevant existing roles know the
 * integration exists, when to use it, how to handle unavailability, and the
 * scope, state-change and verification boundaries they must not bypass.
 */
import { describe, expect, test } from "bun:test"
import { readFileSync } from "fs"
import { join } from "path"

function prompt(name: string): string {
  return readFileSync(join(import.meta.dir, "../../../src/agent/prompt", name), "utf8")
}

describe("Radiochron agent prompt integration", () => {
  test("recon explains availability states, read-only diagnostics, scope and limitations", () => {
    const text = prompt("recon.txt")
    expect(text).toContain("Radiochron")
    expect(text).toContain("radiochron_wifi_status")
    expect(text).toContain("radiochron_wifi_networks")
    expect(text).toContain("radiochron_ble_scan")
    expect(text).toContain("Do not call the local state-changing tools")
    expect(text).toContain("not installed")
    expect(text).toContain("not configured")
    expect(text).toContain("disabled")
    expect(text).toContain("MCP server unavailable")
    expect(text).toContain("must stay inside the engagement target and explicit egress allowlist")
    expect(text).toContain("does not capture handshakes, deauthenticate, create evil twins or crack WPA keys")
    expect(text).toContain("sensitive observations, not verified findings")
  })

  test("attacker explains target scope, local state tools, evidence and the no-active-attacks boundary", () => {
    const text = prompt("attacker.txt")
    expect(text).toContain("radiochron_connectivity_diagnose")
    expect(text).toContain("radiochron_diagnose_incident")
    expect(text).toContain("radiochron_chronicle_start")
    expect(text).toContain("engagement target")
    expect(text).toContain("explicit network egress allowlist")
    expect(text).toContain("cannot capture handshakes, deauthenticate clients, create evil twins or crack WPA keys")
    expect(text).toContain("observed evidence")
    expect(text).toContain("verification_status: observed")
    expect(text).toContain("never mark them verified yourself")
    expect(text).toContain("not installed")
    expect(text).toContain("unavailable")
  })

  test("verifier requires approval for local state changes and independent evidence", () => {
    const text = prompt("verifier.txt")
    expect(text).toContain("Radiochron")
    expect(text).toContain("radiochron_ble_tracker_reset")
    expect(text).toContain("require approval")
    expect(text).toContain("never try to bypass a refusal")
    expect(text).toContain("does not capture handshakes, deauthenticate, create evil twins or crack WPA keys")
    expect(text).toContain("verification_status: observed")
    expect(text).toContain("only independent reproduction plus an evidence package supports a verified finding")
  })

  test("vuln-scan and coordinator reference Radiochron without duplicating the full workflow", () => {
    const vuln = prompt("vuln-scan.txt")
    expect(vuln).toContain("Radiochron")
    expect(vuln).toContain("radiochron_*")
    expect(vuln).toContain("Do not call the local state-changing tools")
    expect(vuln).toContain("cannot capture handshakes, deauthenticate, create evil twins or crack WPA keys")
    const coordinator = prompt("authority-coordinator.txt")
    expect(coordinator).toContain("Radiochron")
    expect(coordinator).toContain("remain observations until independently verified")
    expect(coordinator).toContain("does not perform deauthentication, handshake capture, evil twins or WPA cracking")
  })
})
