/**
 * Free-flow cybersecurity intent classification (Milestone 7).
 *
 * Reuses the existing Argus intent classifier for URL/domain + security intent
 * and adds an explicit-action path for security work that names a local target
 * or describes an authorized application without a URL. Ordinary chat and
 * cybersecurity questions keep the normal conversational path.
 */
import { classify, detectSlashCommand, extractUrl } from "../intent-classifier"

export type FreeflowIntent =
  | { kind: "chat" }
  | { kind: "slash"; command: string }
  | { kind: "security"; target: string; reason: string }

/** Questions and explanations are conversational unless the user issues an
 *  imperative engagement request. */
const EDUCATIONAL_START =
  /^(?:how\s+(?:do|can|would|should)\b|what\s+(?:is|are|does)\b|why\b|explain\b|teach\b|can\s+you\s+explain\b|describe\b|tell\s+me\s+about\b)/i

const IPV4_SOURCE = "(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}"
const LOCAL_TARGET_SOURCE = `(?:localhost|${IPV4_SOURCE}|\\[[0-9a-fA-F:]+\\])(?::\\d{1,5})?(?:\\/[^\\s,;)]*)?`
const LOCAL_TARGET_RE = new RegExp(
  "(?:^|[\\s`\"'(=])(" + LOCAL_TARGET_SOURCE + ")(?=$|[\\s,;)\"'\\]])",
  "i",
)

/**
 * Extract a concrete target URL or a local network target such as
 * `localhost:8080`, `127.0.0.1:8080` or `[::1]:8443`.
 *
 * The shared URL classifier deliberately ignores bare localhost/IP targets, so
 * free-flow security work extracts them here without changing the classifier's
 * existing chat behaviour.
 */
export function extractFreeflowTarget(text: string): string | null {
  const url = extractUrl(String(text ?? ""))
  if (url) return url
  const match = String(text ?? "").match(LOCAL_TARGET_RE)
  const raw = match?.[1]?.trim()
  if (!raw) return null
  try {
    return new URL(raw.startsWith("http") ? raw : `https://${raw}`).href
  } catch {
    return null
  }
}

const SECURITY_ACTION_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  {
    pattern:
      /\b(?:investigate|assess|audit|scan|penetration[- ]?test|pentest|probe|enumerate|recon|reconnoiter|exploit|attack|hunt)\b.{0,100}\b(?:security|vulnerabilit\w*|weakness\w*|exploit\w*|attack surface|exposure|ctf|flags?|web application|web app|endpoint|target|host|domain|site|server|api|application)\b/i,
    reason: "imperative security investigation request",
  },
  {
    pattern: new RegExp(
      `\\b(?:investigate|assess|audit|scan|penetration[- ]?test|pentest|probe|enumerate|recon|reconnoiter|exploit|attack|hunt)\\b.{0,80}${LOCAL_TARGET_SOURCE}`,
      "i",
    ),
    reason: "local target security investigation request",
  },
  {
    pattern:
      /\b(?:find|discover|identify|map|enumerate)\b.{0,80}\b(?:vulnerabilit\w*|weakness\w*|security issues?|attack surface|endpoints?|subdomains?|exposed services?)\b/i,
    reason: "security discovery request",
  },
  {
    pattern:
      /\b(?:test|check|review|analy[sz]e)\b.{0,80}\b(?:for\s+(?:security|vulnerabilit\w*|weakness\w*|injection|xss|sqli)|security\s+(?:weakness|issue|flaw|assessment|test))\b/i,
    reason: "security testing request",
  },
  {
    pattern:
      /\b(?:ctf|capture the flag|flags?)\b.{0,60}\b(?:challenge|target|engagement|platform|machine|box|authori[sz]ed)\b/i,
    reason: "authorized CTF investigation",
  },
  {
    pattern:
      /\b(?:authorized|authorised)\b.{0,60}\b(?:security\s+)?(?:engagement|assessment|test|investigation|target|application|web app)\b/i,
    reason: "authorized security engagement",
  },
]

/** Classify the last user message for the free-flow prompt path. */
export function classifyFreeflowIntent(input: string): FreeflowIntent {
  const text = String(input ?? "").trim()
  if (!text) return { kind: "chat" }
  const slash = detectSlashCommand(text)
  if (slash && slash.type === "slash_command") {
    return { kind: "slash", command: slash.command }
  }
  const existing = classify(text)
  if (existing.type === "assessment") {
    return { kind: "security", target: existing.target, reason: "assessment intent with target" }
  }
  if (existing.type === "slash_command") {
    return { kind: "slash", command: existing.command }
  }
  if (EDUCATIONAL_START.test(text)) return { kind: "chat" }
  // Long pasted reports or code blocks are analysis, not a new engagement.
  if (text.length > 600 || text.split("\n").length > 6) return { kind: "chat" }
  for (const { pattern, reason } of SECURITY_ACTION_PATTERNS) {
    if (pattern.test(text)) {
      return { kind: "security", target: extractFreeflowTarget(text) ?? "", reason }
    }
  }
  return { kind: "chat" }
}

/** Guidance injected when security work is recognized but no target is known. */
export function missingTargetNotice(reason: string): string {
  return [
    "## Security engagement needs a target",
    `The user's message appears to be authorized security work (${reason}), but no explicit target (URL or host) was found.`,
    "Do not open an engagement or run engagement-scoped security tools yet. Ask the user for the authorized target and scope; once they provide it, the session will bind to an engagement and activate the intelligence brief.",
  ].join("\n")
}

/** Guidance injected when opening/binding an engagement failed. */
export function bindingFailureNotice(message: string): string {
  return [
    "## Security engagement could not be started",
    `The engagement context could not be initialized: ${message}`,
    "Do not fall back to an unrelated engagement and do not run engagement-scoped tools. Report the problem to the user and ask for clarification.",
  ].join("\n")
}
