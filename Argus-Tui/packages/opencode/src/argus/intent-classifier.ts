/**
 * ArgusIntentClassifier — Two-stage intent detection for the Argus TUI.
 *
 * Stage 1: Slash command detection (explicit)
 * Stage 2: Natural language intent classification (regex-based, swappable)
 *
 * Design:
 *   Classifier is isolated behind `classify()` so the regex implementation
 *   can be replaced with an ML-based classifier later without changing
 *   any callers.
 */

import { URL } from "url"
import { getArgusTuiCommands } from "./tui-commands"

// ── Public types ────────────────────────────────────────────────

export type ClassifiedIntent =
  | { type: "assessment"; target: string; useLLM: boolean }
  | { type: "chat" }
  | { type: "slash_command"; command: string; args: string }

// ── Stage 1: Slash command detection ────────────────────────────

/**
 * TUI-level process aliases that are not ArgusTuiCommand registry entries.
 * Kept here so the classifier still recognises them as slash commands.
 */
const BUILTIN_SLASH_ALIASES = ["quit", "exit"] as const

/**
 * Build the slash-command set from the TUI command registry itself, so the
 * classifier can never fall behind the commands the TUI actually registers.
 */
function deriveSlashCommands(): Set<string> {
  const names = new Set<string>(BUILTIN_SLASH_ALIASES)
  for (const command of getArgusTuiCommands()) {
    names.add(command.name)
    for (const slash of command.slashes) names.add(slash)
  }
  return names
}

/** Known Argus slash commands, derived from the TUI registry. */
export const SLASH_COMMANDS = deriveSlashCommands()

export function detectSlashCommand(input: string): ClassifiedIntent | null {
  const trimmed = input.trim()
  if (!trimmed.startsWith("/")) return null

  const firstLine = trimmed.split("\n")[0]
  const parts = firstLine.split(/\s+/)
  const cmd = parts[0].slice(1).toLowerCase()

  if (SLASH_COMMANDS.has(cmd)) {
    const args = parts.slice(1).join(" ")
    return { type: "slash_command", command: cmd, args }
  }
  return null
}

// ── Stage 2: Natural language intent classification ─────────────

/**
 * Patterns that trigger assessment routing.
 * These catch explicit assessment requests like:
 *   "assess https://example.com"
 *   "find vulnerabilities in example.com"
 *   "scan juice-shop.herokuapp.com"
 *
 * Two modes:
 *   1. EXACT patterns — require pattern match at start of input
 *   2. CATCH-ALL — triggers when input contains BOTH a domain AND security keywords
 */
const ASSESSMENT_PATTERNS = [
  // Direct command patterns (start-anchored)
  /^(?:please\s+)?(?:run\s+)?assess\s+/i,
  /^(?:please\s+)?(?:run\s+)?scan\s+/i,
  /^(?:please\s+)?(?:run\s+)?recon\s+/i,
  /^(?:please\s+)?(?:run\s+)?audit\s+/i,
  // Natural language patterns (start-anchored)
  /find\s+vulnerabilit(?:y|ies)\s+(?:in|for|on)\s+/i,
  /test\s+\S+\s+for\s+vulnerabilit/i,
  /check\s+security\s+(?:of|for|on)\s+/i,
  /run\s+assessment\s+(?:on|of|against)\s+/i,
  /perform\s+(?:a\s+)?security\s+assessment\s+(?:on|of|against)\s+/i,
  /what\s+vulnerabilit(?:y|ies)\s+does\s+/i,
  /is\s+\S+\s+vulnerable/i,
  /pentest\s+/i,
  /security\s+audit\s+/i,
  // Mid-sentence patterns (not start-anchored)
  /can\s+you\s+(?:assess|scan|audit)\s+/i,
  /i\s+(?:need|want|would\s+like)\s+(?:to\s+)?(?:assess|scan|audit|test)\s+/i,
  /could\s+you\s+(?:assess|scan|audit|test)\s+/i,
  /we\s+(?:should|need\s+to)\s+(?:assess|scan|audit|test)\s+/i,
  /please\s+(?:assess|scan|audit|test|check)\s+/i,
]

/**
 * Security keywords used by the catch-all heuristic.
 * If the input contains a domain AND any of these keywords, it's treated as an assessment.
 */
const SECURITY_KEYWORDS = [
  "vulnerability", "vulnerabilities", "vulnerable",
  "assess", "assessment", "assessed",
  "security", "secure",
  "scan", "scanning", "scanner",
  "penetration test", "pentest",
  "audit", "auditing",
  "recon", "reconnaissance",
  "sql injection", "sqli",
  "xss", "cross.site",
  "csrf", "cross.site.request",
  "injection", "exploit", "exploitation",
  "weakness", "weak", "hack", "hacking",
  "check.*security", "security.*check",
  "test.*security", "security.*test",
  "find.*issue", "find.*problem",
]

/**
 * Check if text contains a domain name (for catch-all assessment detection).
 */
function containsDomain(text: string): boolean {
  // ReDoS protection
  if (text.length > 10000) return false
  return /(?:\w[\w-]*\.)+[a-zA-Z]{2,}(?::\d+)?(?:\/[\w\-./]*)?/.test(text)
}

/**
 * File extensions that look like TLDs to a naive domain regex.
 *
 * A pasted report routinely cites paths like ``mcp_server.py:1114`` or
 * ``CURRENT-REMAINING-GAPS.md:288``. Treating those as scan targets launched an
 * assessment against a source file; the report's security vocabulary supplied
 * the rest of the catch-all. Real hostnames never end in these.
 */
const FILE_EXTENSION_TLDS = new Set([
  "py", "js", "jsx", "ts", "tsx", "mjs", "cjs",
  "json", "jsonc", "md", "mdx", "txt", "rst",
  "yaml", "yml", "toml", "ini", "cfg", "conf", "lock", "env", "log",
  "sh", "bash", "zsh", "fish", "ps1", "bat", "cmd",
  "rs", "go", "java", "kt", "kts", "rb", "php", "cs", "swift",
  "c", "h", "cc", "cpp", "cxx", "hpp", "m", "mm",
  "sql", "html", "htm", "css", "scss", "less", "xml", "svg",
  "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "tar", "gz",
])

/**
 * Reject a regex candidate that is a file reference rather than a hostname.
 *
 * Hostnames may not contain underscores, and source filenames end in a known
 * extension. Both checks are deliberately narrow: real domains such as
 * ``sub.example.com`` pass, ``mcp_server.py:1114`` does not.
 */
function isFileReference(raw: string, text: string, index: number): boolean {
  const host = raw.split(":", 1)[0]!.split("/", 1)[0]!
  const tld = host.split(".").pop()?.toLowerCase() ?? ""
  if (FILE_EXTENSION_TLDS.has(tld)) return true
  if (host.includes("_")) return true
  const before = text.slice(Math.max(0, index - 1), index)
  return /[\/\\@]/.test(before)
}

/**
 * Natural-language assessment requests are short instructions, not pasted
 * reports. Long multi-line analysis must go to chat even when it cites a real
 * domain and contains security vocabulary.
 */
function isInstructionSized(text: string): boolean {
  return text.length <= 600 && text.split("\n").length <= 6
}

/**
 * Count how many unique security-assessment-related keywords match in text.
 */
function countSecurityKeywords(text: string): number {
  const lower = text.toLowerCase()
  const matched = new Set<string>()
  for (const kw of SECURITY_KEYWORDS) {
    if (kw.includes(".*")) {
      if (new RegExp(kw, "i").test(lower)) matched.add(kw)
    } else if (lower.includes(kw)) {
      matched.add(kw)
    }
  }
  return matched.size
}

/**
 * Check if text contains any security-assessment-related keyword.
 */
function containsSecurityKeyword(text: string): boolean {
  return countSecurityKeywords(text) > 0
}

/**
 * Patterns that should ALWAYS go to LLM chat (never assessment).
 */
const LLM_PASSTHROUGH = [
  /^(?:hello|hi|hey|good\s+(?:morning|afternoon|evening))\b/i,
  /^(?:what\s+(?:can\s+you\s+)?do|help|how\s+(?:do\s+)?(?:you\s+)?work)/i,
  /^(?:who\s+(?:are\s+)?you|what\s+(?:are\s+)?you)/i,
  /^(?:explain|describe|what\s+is|how\s+(?:does|do|can|would))/i,
  /^(?:thanks|thank\s+you|cheers|bye|goodbye)\b/i,
  /^(?:write|create|make|build|implement|code|program|script)\s+/i,
  /^(?:refactor|fix|debug|optimize)\s+/i,
  // Meta questions about a pasted report or claim are chat, not a new scan.
  /^(?:i\s+said\s+)?(?:is|was)\s+(?:this|that)\b.*\b(?:valid|correct|accurate|true|right)\b/i,
  /^(?:review|validate|check|analy[sz]e)\s+(?:this|that|the\s+following)\b/i,
  /^(?:can|could|would)\s+you\s+(?:review|validate|check|analy[sz]e)\s+(?:this|that)\b/i,
]

/**
 * Extract a valid URL from text.
 * Uses new URL() for validation after normalization.
 */
export function extractUrl(text: string): string | null {
  // First try to find a full URL with scheme
  const urlWithScheme = text.match(/https?:\/\/[^\s,;)]+/i)
  if (urlWithScheme) {
    try {
      const parsed = new URL(urlWithScheme[0])
      return parsed.href
    } catch {
      // fall through
    }
  }

  // Try to find a domain-like pattern (e.g. example.com, sub.example.com:8080)
  const domainMatch = text.match(/(?:\w[\w-]*\.)+[a-zA-Z]{2,}(?::\d+)?(?:\/[\w\-./]*)?/)
  if (domainMatch) {
    const raw = domainMatch[0]
    if (isFileReference(raw, text, domainMatch.index ?? 0)) return null
    // Filter out things like "hello.world" or "test.file.name" that aren't domains
    const parts = raw.split(".")
    const tld = parts[parts.length - 1]
    if (tld.length < 2) return null // .x or .a aren't valid TLDs
    // Must have at least one dot with a valid-looking TLD
    if (parts.length < 2) return null
    try {
      const normalized = raw.startsWith("http") ? raw : `https://${raw}`
      const parsed = new URL(normalized)
      return parsed.href
    } catch {
      return null
    }
  }

  return null
}

/**
 * Core intent classification.
 * Given raw user input, determine if it's an assessment request or chat.
 */
export function classify(input: string): ClassifiedIntent {
  const trimmed = input.trim()
  if (!trimmed) return { type: "chat" }

  // Stage 1: Check for slash commands first
  const slashResult = detectSlashCommand(trimmed)
  if (slashResult) return slashResult

  // Hard passthrough for explicit chat patterns
  for (const pattern of LLM_PASSTHROUGH) {
    if (pattern.test(trimmed)) return { type: "chat" }
  }

  // Stage 2: Check assessment patterns (exact match first)
  const target = extractUrl(trimmed)

  // Check exact patterns. A pasted report can contain an assessment phrase and
  // a real domain; only short instructions are requests.
  if (target && isInstructionSized(trimmed)) {
    for (const pattern of ASSESSMENT_PATTERNS) {
      if (pattern.test(trimmed)) {
        const useLLM = /^assess\b/i.test(trimmed) && !/deterministic/i.test(trimmed)
        return { type: "assessment", target, useLLM }
      }
    }
  }

  // Stage 3: Catch-all — URL + 2+ security keywords = assessment
  // This catches phrasings that don't match exact patterns but clearly
  // intend an assessment (e.g. "I need to test example.com for vulns").
  // Requiring 2+ keywords reduces false positives from casual chat
  // that happens to mention a domain and a single security term.
  if (target && isInstructionSized(trimmed) && containsDomain(trimmed) && countSecurityKeywords(trimmed) >= 2) {
    return { type: "assessment", target, useLLM: true }
  }

  return { type: "chat" }
}
