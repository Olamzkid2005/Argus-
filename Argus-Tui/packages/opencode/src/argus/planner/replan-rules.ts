import type { PlannerContext, NormalizedFinding, Hypothesis, AttackChain } from "./types"
import { Capability } from "./capabilities"

/**
 * Chain-to-capability reference table — matches attack_graph.py CHAIN_RULES.
 *
 * NOTE: The actual chain→capability mapping happens server-side in
 * attack_graph.py's generate_plan_from_graph() via CHAIN_TO_CAPABILITIES.
 * This TypeScript map is kept as documentation of the expected chain IDs
 * and their associated capabilities. It is NOT directly consumed by the
 * planner — the planner reads `chainPlans` from the Python response.
 *
 * Chain IDs from attack_graph.py CHAIN_RULES mapped to exploitation capabilities.
 */
export const REPLAN_CHAINS: Record<string, Capability[]> = {
  chain_1: [Capability.PHISHING_CHAIN],                       // Open Redirect → OAuth Theft → ATO
  chain_2: [Capability.SESSION_HIJACK_ATTEMPT],               // XSS + CSRF → ATO
  chain_3: [Capability.CLOUD_METADATA_PROBE, Capability.POST_EXPLOITATION], // SSRF → Cloud Metadata → AWS Compromise
  chain_4: [Capability.LATERAL_MOVEMENT],                     // LFI + File Upload → RCE
  chain_5: [Capability.CREDENTIAL_REPLAY],                    // Subdomain Takeover + CORS → Credential Theft
  chain_6: [Capability.SESSION_HIJACK_ATTEMPT],               // XSS → Session Token Theft → ATO
  chain_7: [Capability.POST_EXPLOITATION],                    // IDOR + Mass Assignment → PrivEsc
  chain_8: [Capability.PHISHING_CHAIN],                       // Open Redirect + Phishing
}

export const REPLAN_INSERTABLE: Record<string, Capability> = {
  graphql: Capability.GRAPHQL_ASSESSMENT,
  // expressjs subtype → VULNERABILITY_SCANNING: no dedicated Express CVE scanner exists.
  // Replan will re-run generic vulnerability scanners to catch Express-specific CVEs.
  expressjs: Capability.VULNERABILITY_SCANNING,
  swagger: Capability.API_DOCS_ANALYSIS,
  openapi: Capability.API_DOCS_ANALYSIS,
  jwt: Capability.JWT_ANALYSIS,
  ssrf_parameters: Capability.SSRF_CHECK,
  // A parameter arjun proved the server accepts widens the API surface; the
  // executedCapabilities guard keeps it from re-running api_probing.
  parameter_discovery: Capability.API_PROBING,
  sqli_reflective: Capability.SQLI_DETECTION,
  sqli_blind: Capability.SQLI_DETECTION,
  // LLM polyglot probe triggers: route reflection/template signals to the
  // multi-vector tool instead of the generic scanner.
  xss_reflected: Capability.XSS_DETECTION,
  xss_stored: Capability.XSS_DETECTION,
  xss_dom: Capability.XSS_DETECTION,
  ssti: Capability.TEMPLATE_SCANNING,
  template_injection: Capability.TEMPLATE_SCANNING,
  command_injection: Capability.COMMAND_INJECTION,

  // Confirmed-vulnerability chains that turn scanner output into red team actions.
  sqli_confirmed: Capability.POST_EXPLOITATION,
  ssrf_confirmed: Capability.CLOUD_METADATA_PROBE,
  xss_confirmed: Capability.SESSION_HIJACK_ATTEMPT,
  rce_confirmed: Capability.LATERAL_MOVEMENT,
  open_redirect: Capability.PHISHING_CHAIN,
  // Web scanner breadth findings (tools/web_scanner_checks). Without these
  // mappings the checks run, report, and then replanning logs "Unknown subtype"
  // and never acts on them. The executedCapabilities guard keeps an already-run
  // capability from being queued twice.
  missing_security_headers: Capability.SECURITY_ANALYSIS,
  missing_csp: Capability.SECURITY_ANALYSIS,
  weak_csp: Capability.SECURITY_ANALYSIS,
  insecure_cookie: Capability.SESSION_HIJACK_ATTEMPT,
  reflected_origin_cors: Capability.API_PROBING,
  wildcard_cors: Capability.API_PROBING,
  exposed_secret: Capability.CREDENTIAL_REPLAY,
  // Web-scanner breadth findings observed live against Juice Shop (run 25).
  // Each maps to the capability that can verify it — without these, HIGH
  // scanner output never entered the decision loop and synthesis had nothing
  // falsifiable to work with. Subtypes with no verifier (NO_RATE_LIMITING,
  // NO_HTTPS, RACE_CONDITION, HTTP_VERB_TAMPERING) stay unmapped by design:
  // a hypothesis without a verification step is not a hypothesis.
  graphql_depth_limit_missing: Capability.GRAPHQL_ASSESSMENT,
  graphql_introspection_enabled: Capability.GRAPHQL_ASSESSMENT,
  graphql_deep_introspection: Capability.GRAPHQL_ASSESSMENT,
  graphql_sqli_resolver: Capability.GRAPHQL_ASSESSMENT,
  mass_assignment: Capability.API_PROBING,
  mass_assignment_card_limits: Capability.API_PROBING,
  exposed_sensitive_file: Capability.CONTENT_DISCOVERY,
  exposed_debug_endpoint: Capability.SECURITY_ANALYSIS,
  openapi_spec_exposed: Capability.API_DOCS_ANALYSIS,
  // AI surface findings from ai-surface/ai_surface_detected: queue the prompt-
  // injection / AI-disclosure scanner. Without this the LLM plan (which often
  // omits an ai_testing phase) never reaches ai_vuln_scanner on an app whose
  // AI surface recon just found.
  ai_surface_detected: Capability.AI_VULNERABILITY_TESTING,
  ai_endpoint: Capability.AI_VULNERABILITY_TESTING,
  ai_endpoints: Capability.AI_VULNERABILITY_TESTING,
  ai_surface_mapping: Capability.AI_VULNERABILITY_TESTING,
  // JWT / session lifecycle signals from web_scanner & jwt_tool.
  no_token_expiration: Capability.JWT_ANALYSIS,
  excessive_token_lifetime: Capability.JWT_ANALYSIS,
  token_in_localstorage: Capability.JWT_ANALYSIS,
  token_in_url: Capability.JWT_ANALYSIS,
  jwt_weakness: Capability.JWT_ANALYSIS,
  // Reset-token strength is assessed by the web scanner; requeue a scan when
  // it reports a weak/short token so the finding is carried into verification.
  weak_reset_token: Capability.VULNERABILITY_SCANNING,
  short_reset_token: Capability.VULNERABILITY_SCANNING,
  // Business-logic findings no longer disappear from the decision loop.
  no_rate_limiting: Capability.SECURITY_ANALYSIS,
  race_condition: Capability.API_PROBING,
  negative_amount_accepted: Capability.API_PROBING,
  no_transaction_limit: Capability.API_PROBING,
  replay_vulnerable: Capability.API_PROBING,
  predictable_identifiers: Capability.API_PROBING,
  predictable_card_number: Capability.API_PROBING,
  sensitive_field_exposure: Capability.API_PROBING,
  card_details_exposed: Capability.API_PROBING,
  unrestricted_file_upload: Capability.CONTENT_DISCOVERY,
  // testssl emits TLS_VULNERABILITY for protocol/cipher weaknesses. There is no
  // dedicated TLS capability, so route it to the generic scan; the
  // executedCapabilities guard keeps a re-check from queuing a duplicate phase.
  tls_vulnerability: Capability.VULNERABILITY_SCANNING,
  // Bucket permission findings map back to the S3 capability that found them;
  // it is already executed, so no duplicate scan is queued.
  s3_public_bucket_listing: Capability.S3_SCANNING,
  s3_public_object: Capability.S3_SCANNING,
  s3_anonymous_write: Capability.S3_SCANNING,
  url_discovery: Capability.CONTENT_DISCOVERY,
  subdomain_discovery: Capability.WEB_RECON,
}

/**
 * Parser subtypes that prove an injection point is real (emitted by sqlmap /
 * llm_polyglot differentials). Any one of these queues a single gated
 * POST_EXPLOITATION phase running llm_exploit_sample, whose destructive flag
 * makes the executor pop `Run this tool? [y/N]` in an interactive terminal —
 * the "exploit possible, proceed?" moment. The executedCapabilities +
 * replanCount guards in planner.ts keep it to one popup per engagement.
 */
export const CONFIRMED_INJECTION_SUBTYPES: Record<string, Capability> = {
  sql_injection: Capability.POST_EXPLOITATION,
  sql_injection_boolean_blind: Capability.POST_EXPLOITATION,
  sql_injection_time_blind: Capability.POST_EXPLOITATION,
  sql_injection_union: Capability.POST_EXPLOITATION,
  sql_injection_error: Capability.POST_EXPLOITATION,
  sql_injection_stacked: Capability.POST_EXPLOITATION,
  sqli: Capability.POST_EXPLOITATION,
  xss_reflected: Capability.POST_EXPLOITATION,
  xss_stored: Capability.POST_EXPLOITATION,
  ssti: Capability.POST_EXPLOITATION,
  command_injection: Capability.POST_EXPLOITATION,
}

/**
 * Finding subtypes that describe an observation, not a vulnerability.
 *
 * Every recon phase emits these (`OPEN_PORT`, `HTTP_ENDPOINT`,
 * `CRAWLED_ENDPOINT`, `technology_detection`, `raw_output`, `port_open`,
 * `web_vulnerability`), so they can never map to a replan capability and
 * logging them buried the subtypes that genuinely have no mapping. Listed
 * explicitly rather than pattern-matched so a new vulnerability subtype cannot
 * slip in silently.
 */
const INFORMATIONAL_SUBTYPES = new Set([
  "open_port",
  "port_open",
  "http_endpoint",
  "crawled_endpoint",
  "discovered_endpoint",
  "dns_resolution",
  "dns_resolution_negative",
  "endpoint",
  "technology_detection",
  "technology",
  "tech_detected",
  "raw_output",
  "web_vulnerability",
  // Clean negatives from the discovery shims: the check executed and found
  // nothing, so there is no new capability to add.
  "parameter_discovery_negative",
  "sql_injection_not_found",
  "vulnerability_scan_negative",
  "s3_permissions_negative",
  "url_discovery_negative",
  "subdomain_discovery_negative",
  "subdomain_permutation",
  "waf_detected",
  "waf_detection_negative",
  "info",
  "informational",
  "observation",
])

/**
 * Subtypes already reported as unmapped in this process.
 *
 * `determineNewCapabilities()` runs after every phase, over every finding, so
 * a single unmapped subtype printed its warning dozens of times per run.
 */
const reportedUnmappedSubtypes = new Set<string>()

/** Confidence threshold for hypotheses to trigger replanning. */
const HYPOTHESIS_CONFIDENCE_THRESHOLD = 0.6

/** Map hypothesis description keywords to verification capabilities. */
const HYPOTHESIS_KEYWORD_CAPABILITIES: Array<{ keywords: string[]; capability: Capability }> = [
  { keywords: ["sql", "sqli", "sql injection", "blind sql"], capability: Capability.SQLI_DETECTION },
  { keywords: ["xss", "cross-site scripting", "reflected xss", "stored xss", "dom xss"], capability: Capability.VULNERABILITY_SCANNING },
  { keywords: ["jwt", "token", "auth bypass", "authentication"], capability: Capability.JWT_ANALYSIS },
  { keywords: ["bola", "idor", "broken access", "privilege"], capability: Capability.POST_EXPLOITATION },
  { keywords: ["ssrf", "server-side request"], capability: Capability.SSRF_CHECK },
  { keywords: ["rce", "command injection", "remote code"], capability: Capability.COMMAND_INJECTION },
  { keywords: ["secret", "credential", "api key", "token exposed"], capability: Capability.CREDENTIAL_REPLAY },
  { keywords: ["redirect", "open redirect"], capability: Capability.PHISHING_CHAIN },
]

/**
 * Capabilities a hypothesis explicitly names (via synthesis or a worker that
 * attributes its suggestion). Honored alongside the keyword fallback below so
 * a hypothesis that already knows its verification step does not depend on
 * prose matching to enter the decision loop.
 */
export function capabilitiesFromHypotheses(hypotheses: Hypothesis[]): Set<Capability> {
  const known = new Set(Object.values(Capability) as string[])
  const result = new Set<Capability>()
  for (const h of hypotheses) {
    if (h.status !== "UNVERIFIED" || h.confidence < HYPOTHESIS_CONFIDENCE_THRESHOLD) {
      continue
    }
    if (h.suggestedCapability && known.has(h.suggestedCapability)) {
      result.add(h.suggestedCapability as Capability)
    }
    const desc = h.description.toLowerCase()
    for (const { keywords, capability } of HYPOTHESIS_KEYWORD_CAPABILITIES) {
      if (keywords.some((kw) => desc.includes(kw))) {
        result.add(capability)
      }
    }
  }
  return result
}

/**
 * Deterministic hypothesis synthesis: turn actionable MEDIUM+ findings into
 * UNVERIFIED hypotheses naming their verification step.
 *
 * This is the generation half the live loop was missing — the worker loads
 * hypotheses from Postgres (absent in CLI runs) and nothing ever wrote any,
 * so `capabilitiesFromHypotheses` sat idle. Synthesis runs on findings whose
 * subtype already maps to a follow-up capability the run has not executed:
 * the hypothesis is falsifiable (run the capability, confirm or kill it) and
 * enters replan through the same threshold gate as worker hypotheses.
 *
 * Bounded (max 25, severity-first) and deduplicated per subtype+endpoint so
 * a noisy recon phase cannot flood the hypothesis set.
 */
export function synthesizeHypotheses(
  findings: NormalizedFinding[],
  executedCapabilities: ReadonlySet<string>,
  maxHypotheses = 25,
): Hypothesis[] {
  const seen = new Set<string>()
  const out: Hypothesis[] = []
  const ranked = [...findings]
    .filter((f) => !f.negative && f.severity >= 2 && f.subtype)
    .sort((a, b) => b.severity - a.severity)
  for (const f of ranked) {
    if (out.length >= maxHypotheses) break
    const key = f.subtype!.toLowerCase()
    const followUp =
      CONFIRMED_INJECTION_SUBTYPES[key] ?? REPLAN_INSERTABLE[key]
    if (!followUp || executedCapabilities.has(followUp)) continue
    const endpoint = f.url ?? f.title
    const dedup = `${key}::${endpoint}`
    if (seen.has(dedup)) continue
    seen.add(dedup)
    out.push({
      id: `hyp-${key}-${seen.size}`,
      description: `${f.subtype} at ${endpoint}: ${f.title} — verify with ${followUp}`,
      confidence: f.severity >= 4 ? 0.8 : 0.7,
      status: "UNVERIFIED",
      suggestedCapability: followUp,
    })
  }
  return out
}

export function determineNewCapabilities(context: PlannerContext): Set<Capability> {
  const result = new Set<Capability>()

  for (const finding of context.findings) {
    const subtype = finding.subtype
    if (subtype) {
      // Parsers disagree on casing: some emit "sqli_reflective", the discovery
      // shims emit "PARAMETER_DISCOVERY". The tables are lowercase, so look up
      // the normalised key — otherwise a real subtype logs as unknown.
      const subtypeKey = subtype.toLowerCase()
      // Confirmed injection holes escalate independently of any re-scan
      // mapping below: a proven hole pops the gated exploit question even
      // when its detection capability already ran.
      const confirmedCap = CONFIRMED_INJECTION_SUBTYPES[subtypeKey]
      if (confirmedCap && !context.executedCapabilities.has(confirmedCap)) {
        result.add(confirmedCap)
      }
      if (REPLAN_INSERTABLE[subtypeKey]) {
        const cap = REPLAN_INSERTABLE[subtypeKey]
        if (finding.negative) {
          // Negative findings trigger capability insertion even if the
          // capability was already executed — the absence of a finding
          // suggests a different tool/approach is needed.
          result.add(cap)
        } else if (!context.executedCapabilities.has(cap)) {
          result.add(cap)
        }
      } else if (!INFORMATIONAL_SUBTYPES.has(subtypeKey)) {
        // Deduplicated: one line per subtype per process instead of one per
        // finding per phase. Informational recon subtypes are skipped entirely
        // — they have no capability to map to by design.
        if (!reportedUnmappedSubtypes.has(subtype)) {
          reportedUnmappedSubtypes.add(subtype)
          console.debug(`[replan-rules] Unknown subtype "${subtype}" — no capability mapping (add to REPLAN_INSERTABLE if needed)`)
        }
      }
    }
  }

  // Hypothesis-driven capabilities: unverified hypotheses with sufficient
  // confidence can trigger replanning even when no finding subtype maps to them.
  if (context.hypotheses && context.hypotheses.length > 0) {
    const hypCaps = capabilitiesFromHypotheses(context.hypotheses)
    for (const cap of hypCaps) {
      if (!context.executedCapabilities.has(cap)) {
        result.add(cap)
      }
    }
  }

  return result
}
