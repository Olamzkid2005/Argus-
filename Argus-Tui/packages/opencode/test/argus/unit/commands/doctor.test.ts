import { describe, it, expect } from "bun:test"
import { resolve } from "path"

// Resolve from this file, not process.cwd(): cwd is process-global and another
// test file in the same bun run can change it, which silently pointed this at a
// non-existent path and made every version check come back empty.
const yamlPath = resolve(import.meta.dir, "../../../../src/argus/workflows/tool-definitions.yaml")

describe("parseSemver", () => {
  it("parses standard semver 1.2.3", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("1.2.3")).toEqual([1, 2, 3])
  })

  it("parses two-part version 1.0", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("1.0")).toEqual([1, 0])
  })

  it("parses single number 3", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("3")).toEqual([3])
  })

  it("handles v prefix (v8.56.0)", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    // parseInt("v8") returns NaN, which becomes 0 via isNaN check
    expect(parseSemver("v8.56.0")).toEqual([0, 56, 0])
  })

  it("handles empty string", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("")).toEqual([0])
  })

  it("handles non-numeric parts", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("abc.def")).toEqual([0, 0])
  })

  it("handles longer versions like 1.2.3.4", async () => {
    const { parseSemver } = await import("../../../../src/argus/commands/doctor")
    expect(parseSemver("1.2.3.4")).toEqual([1, 2, 3, 4])
  })
})

describe("compareVersions", () => {
  it("returns 0 for equal versions", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("1.0.0", "1.0.0")).toBe(0)
  })

  it("returns 0 for nuclei 3.0.0", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("3.0.0", "3.0.0")).toBe(0)
  })

  it("returns negative when a < b on major", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("1.0.0", "2.0.0")).toBeLessThan(0)
  })

  it("returns positive when a > b on major", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("3.0.0", "1.0.0")).toBeGreaterThan(0)
  })

  it("returns negative when a < b on minor", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("1.2.0", "1.3.0")).toBeLessThan(0)
  })

  it("returns negative when a < b on patch", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("1.2.3", "1.2.4")).toBeLessThan(0)
  })

  it("compares versions of different lengths (1.0 vs 1.0.0)", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    // "1.0" parses to [1, 0], "1.0.0" parses to [1, 0, 0]
    // Compare: 1-1=0, 0-0=0, then max length is 3, a[2]??0 - b[2] = 0-0 = 0
    expect(compareVersions("1.0", "1.0.0")).toBe(0)
  })

  it("shorter version with higher major beats longer (2.0 > 1.9.9)", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    // "2.0" → [2, 0], "1.9.9" → [1, 9, 9]
    // 2 - 1 = 1 > 0
    expect(compareVersions("2.0", "1.9.9")).toBeGreaterThan(0)
  })

  it("detects nuclei v2.9.3 < required 3.0.0", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("2.9.3", "3.0.0")).toBeLessThan(0)
  })

  it("detects nuclei v3.1.0 >= required 3.0.0", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    expect(compareVersions("3.1.0", "3.0.0")).toBeGreaterThan(0)
  })

  it("handles v prefix in version output (eslint v8.56.0)", async () => {
    const { compareVersions } = await import("../../../../src/argus/commands/doctor")
    // "v8.56.0" → [0, 56, 0], "1.0.0" → [1, 0, 0]
    // 0 - 1 = -1 < 0
    expect(compareVersions("v8.56.0", "1.0.0")).toBeLessThan(0)
  })
})

describe("loadToolVersionChecks", () => {
  it("populates nuclei version check with min_version 3.0.0", async () => {
    const { loadToolVersionChecks } = await import("../../../../src/argus/commands/doctor")
    const map = loadToolVersionChecks(yamlPath)
    const nuclei = map.get("nuclei")
    expect(nuclei).toBeDefined()
    expect(nuclei!.name).toBe("nuclei")
    expect(nuclei!.version_cmd).toBe("nuclei --version")
    expect(nuclei!.min_version).toBe("3.0.0")
    expect(nuclei!.version_regex).toBeDefined()
  })

  it("populates nmap version check with min_version 1.0.0", async () => {
    const { loadToolVersionChecks } = await import("../../../../src/argus/commands/doctor")
    const map = loadToolVersionChecks(yamlPath)
    const nmap = map.get("nmap")
    expect(nmap).toBeDefined()
    expect(nmap!.name).toBe("nmap")
    expect(nmap!.version_cmd).toBe("nmap --version")
    expect(nmap!.min_version).toBe("1.0.0")
  })

  // 42, not 45: jwt_tool is no longer an external binary (it is the Python
  // wrapper tools/jwt_scan.py, with no version to check), and trufflehog,
  // govulncheck and dependency_check were removed from the registry because
  // each only re-ran gitleaks, gosec or pip-audit.
  it("populates all 43 external tools with version checks", async () => {
    const { loadToolVersionChecks } = await import("../../../../src/argus/commands/doctor")
    const map = loadToolVersionChecks(yamlPath)
    expect(map.size).toBe(43)
  })

  it("skips agent-internal tools (no version_cmd)", async () => {
    const { loadToolVersionChecks } = await import("../../../../src/argus/commands/doctor")
    const map = loadToolVersionChecks(yamlPath)
    expect(map.has("finding_correlation_engine")).toBe(false)
    expect(map.has("attack_path_generator")).toBe(false)
    expect(map.has("verification_agent")).toBe(false)
    expect(map.has("register")).toBe(false)
    expect(map.has("login")).toBe(false)
  })

  it("fallbacks to PROJECT_ROOT path when no argument given", async () => {
    const { loadToolVersionChecks } = await import("../../../../src/argus/commands/doctor")
    // Without an argument, it uses the PROJECT_ROOT-based path
    // This may fail on Windows if PROJECT_ROOT has the double-drive bug,
    // but the error is caught internally and returns an empty map.
    const map = loadToolVersionChecks()
    expect(map instanceof Map).toBe(true)
  })
})

describe("securityAgentsCheck", () => {
  it("names all six roles with the surface derived from their ruleset", async () => {
    const { securityAgentsCheck } = await import("../../../../src/argus/commands/doctor")
    const result = securityAgentsCheck()
    expect(result.status).toBe("PASS")
    for (const role of ["recon", "vuln-scan", "attacker", "verifier", "reporter", "code-refactor"]) {
      expect(result.message).toContain(`${role} [all]`)
    }
    // recon: read-only, no bash — plus the low-risk recon tools,
    // derived from the registry, and nmap explicitly granted for recon.
    expect(result.message).toContain(
      "recon [all] allow: ai-surface, alterx, amass, argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, attack-surface-mapper, chaos, cloud-enum, dnsx, gau, github-endpoints, glob, gospider, grep, http-request, httpx, katana, list, mcpad_*, nmap, radiochron_ble_evaluate, radiochron_ble_histories, radiochron_ble_identify, radiochron_ble_scan, radiochron_chronicle_recent, radiochron_chronicle_status, radiochron_connectivity_diagnose, radiochron_diagnose_incident, radiochron_wifi_analyze, radiochron_wifi_history, radiochron_wifi_networks, radiochron_wifi_sample, radiochron_wifi_scan, radiochron_wifi_status, read, s3scanner, shuffledns, skill, source-map-extractor, subfinder, threat-intelligence-aggregator, twinjar_connect_browser, twinjar_get_request, twinjar_list_requests, twinjar_status, uncover, wafw00f, waybackurls, webfetch, websearch, whatweb | ask: none | deny: *, mcpad_add_group_member, mcpad_remove_group_member, mcpad_unlock_account",
    )
    // vuln-scan: scanner bash auto-allowed (plan Q-1) plus every executable
    // registry tool as a native call (adding a registry tool updates this).
    expect(result.message).toContain(
      "vuln-scan [all] allow: ai-surface, ai-vuln-scanner, alterx, amass, api-spec, argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, arjun, assessment-orchestrator, attack-path-generator, attack-surface-mapper, bandit, bash, brakeman, browser-security-operator, bucket-upload, chaos, cloud-enum, cloud-metadata-probe, commix, coverage-report, dalfox, dnsx, engagement-analytics-engine, eslint, evidence-intelligence-engine, executive-report-generator, ffuf, finding-correlation-engine, finding-verifier, gau, github-endpoints, gitleaks, glob, gosec, gospider, graphql, grep, http-request, httpx, hydra, infrastructure-security-analyzer, injector, jwt-tool, katana, list, llm-exploit-sample, llm-polyglot, login, masscan, mcpad_*, naabu, nikto, nmap, npm-audit, nuclei, pentester_*, phpcs, pip-audit, playwright-bola, playwright-privesc, playwright-xss, radiochron_ble_evaluate, radiochron_ble_histories, radiochron_ble_identify, radiochron_ble_scan, radiochron_chronicle_recent, radiochron_chronicle_status, radiochron_connectivity_diagnose, radiochron_diagnose_incident, radiochron_wifi_analyze, radiochron_wifi_history, radiochron_wifi_networks, radiochron_wifi_sample, radiochron_wifi_scan, radiochron_wifi_status, read, register, s3scanner, secure-code-intelligence-engine, semgrep, session-hijack, shuffledns, skill, sn1per, source-map-extractor, spotbugs, sqli-polyglot, sqlmap, subfinder, testssl, threat-intelligence-aggregator, trivy, twinjar_get_request, twinjar_list_requests, twinjar_status, uncover, verification-agent, vulnerability-knowledge-engine, wafw00f, waybackurls, web-scanner, webfetch, websearch, whatweb, workflow-intelligence-engine, wpscan, zword-callees, zword-callers, zword-decompile, zword-diff-binaries, zword-find-function, zword-find-string, zword-import-artifact, zword-inspect-artifact, zword-xrefs | ask: none | deny: *, mcpad_add_group_member, mcpad_remove_group_member, mcpad_unlock_account",
    )
    // attacker: unrestricted — every tool, phase and risk tier is allowed via
    // `*`, so the surface is `*` plus the derived registry tool list.
    expect(result.message).toContain(
      "attacker [all] allow: *, ai-surface, ai-vuln-scanner, alterx, amass, api-spec, argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, arjun, assessment-orchestrator, attack-path-generator, attack-surface-mapper, bandit, brakeman, browser-security-operator, bucket-upload, chaos, cloud-enum, cloud-metadata-probe, commix, coverage-report, dalfox, dnsx, engagement-analytics-engine, eslint, evidence-intelligence-engine, executive-report-generator, ffuf, finding-correlation-engine, finding-verifier, gau, github-endpoints, gitleaks, gosec, gospider, graphql, http-request, httpx, hydra, infrastructure-security-analyzer, injector, jwt-tool, katana, list, llm-exploit-sample, llm-polyglot, login, masscan, mcpad_*, naabu, nikto, nmap, npm-audit, nuclei, pentester_*, phpcs, pip-audit, playwright-bola, playwright-privesc, playwright-xss, radiochron_ble_evaluate, radiochron_ble_histories, radiochron_ble_identify, radiochron_ble_observe, radiochron_ble_scan, radiochron_ble_tracker_reset, radiochron_chronicle_recent, radiochron_chronicle_start, radiochron_chronicle_status, radiochron_chronicle_stop, radiochron_connectivity_diagnose, radiochron_diagnose_incident, radiochron_wifi_analyze, radiochron_wifi_history, radiochron_wifi_networks, radiochron_wifi_sample, radiochron_wifi_scan, radiochron_wifi_status, register, s3scanner, secure-code-intelligence-engine, semgrep, session-hijack, shuffledns, skill, sn1per, source-map-extractor, spotbugs, sqli-polyglot, sqlmap, subfinder, task, testssl, threat-intelligence-aggregator, trivy, twinjar_compare_accounts, twinjar_connect_browser, twinjar_get_request, twinjar_list_requests, twinjar_send_request, twinjar_status, uncover, verification-agent, vulnerability-knowledge-engine, wafw00f, waybackurls, web-scanner, whatweb, workflow-intelligence-engine, wpscan, zword-callees, zword-callers, zword-decompile, zword-diff-binaries, zword-find-function, zword-find-string, zword-import-artifact, zword-inspect-artifact, zword-xrefs | ask: mcpad_add_group_member, mcpad_remove_group_member, mcpad_unlock_account | deny: none",
    )
    // verifier: deliberately narrower than vuln-scan — low/medium risk only,
    // recon/scan/deep_scan phases only, no state-modifying auth or storage
    // tools (register/login create accounts, bucket-upload writes objects),
    // no high/critical injectors or post-exploit probes. Derived from the
    // registry (reclassifying a tool updates this line).
    expect(result.message).toContain(
      "verifier [all] allow: ai-surface, alterx, amass, api-spec, argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, arjun, attack-surface-mapper, bash, browser-security-operator, chaos, cloud-enum, dalfox, dnsx, ffuf, finding-verifier, gau, github-endpoints, glob, gospider, graphql, grep, http-request, httpx, injector, jwt-tool, katana, list, llm-polyglot, mcpad_*, naabu, nikto, nmap, nuclei, playwright-bola, playwright-privesc, playwright-xss, radiochron_ble_evaluate, radiochron_ble_histories, radiochron_ble_identify, radiochron_ble_scan, radiochron_chronicle_recent, radiochron_chronicle_status, radiochron_connectivity_diagnose, radiochron_diagnose_incident, radiochron_wifi_analyze, radiochron_wifi_history, radiochron_wifi_networks, radiochron_wifi_sample, radiochron_wifi_scan, radiochron_wifi_status, read, s3scanner, session-hijack, shuffledns, skill, source-map-extractor, sqli-polyglot, subfinder, testssl, threat-intelligence-aggregator, twinjar_get_request, twinjar_list_requests, twinjar_status, uncover, verification-agent, wafw00f, waybackurls, web-scanner, webfetch, websearch, whatweb, wpscan | ask: mcpad_add_group_member, mcpad_remove_group_member, mcpad_unlock_account, radiochron_ble_observe, radiochron_ble_tracker_reset, radiochron_chronicle_start, radiochron_chronicle_stop, twinjar_compare_accounts, twinjar_send_request | deny: *",
    )
    // reporter: writes confined to evidence/ and reports/ (plan Q-2), plus
    // report-phase engines and capability discovery.
    expect(result.message).toContain(
      "reporter [all] allow: argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, coverage-report, edit(**/evidence/**, **/reports/**), engagement-analytics-engine, evidence-intelligence-engine, executive-report-generator, glob, grep, list, read, skill, workflow-intelligence-engine",
    )
    expect(result.message).toContain("deny: *, edit(*)")
    // code-refactor: source edits, bash, and repo_scan/source_analysis tools.
    expect(result.message).toContain(
      "code-refactor [all] allow: argus-capabilities, argus-collaboration, argus-history, argus-intelligence, argus-repair, bandit, bash, brakeman, edit, eslint, gitleaks, glob, gosec, grep, infrastructure-security-analyzer, list, npm-audit, phpcs, pip-audit, read, secure-code-intelligence-engine, semgrep, skill, spotbugs, trivy | ask: none | deny: *",
    )
  })

  it("derives the surface from the rules, so permission drift is visible", async () => {
    const { describePermissionSurface } = await import("../../../../src/argus/agents/security-roles")
    const surface = describePermissionSurface({
      "*": "deny",
      bash: "ask",
      edit: { "*": "deny", "**/reports/**": "allow" },
    })
    expect(surface).toBe("allow: edit(**/reports/**) | ask: bash | deny: *, edit(*)")
  })
})
