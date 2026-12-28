/**
 * Deterministic skill discovery and ranking.
 *
 * Discovery answers one question: "given what Argus already knows about this
 * engagement, which existing skill documents would help with the work it is
 * about to do?" It is pure, local and model-free. An LLM is never required, and
 * no LLM can add a skill id that is not in the imported index.
 *
 * Ranking signals are additive and recorded per candidate so every selection
 * can state why it was made. Those reasons are what reach the plan, the
 * checkpoint and the worker — a skill is never selected silently.
 *
 * Integration contract: this module only reads the index. It cannot register a
 * tool, change a capability's providers, expand scope or alter a finding.
 */

import { readFileSync } from "fs"
import { join } from "path"

import type { SkillRegistry } from "./registry"
import { normaliseText, tokenize } from "./text"
import type {
  SkillCandidate,
  SkillDiscoveryContext,
  SkillDiscoveryResult,
  SkillRecord,
  SkillSelection,
  SkillSignal,
} from "./types"

export const DEFAULT_MAX_SKILLS = 3
export const DEFAULT_MIN_SCORE = 6
/** Cap on diagnostics returned so a noisy context cannot bloat a checkpoint. */
const MAX_SIGNALS_PER_CANDIDATE = 12

/** Phase names Argus uses, used to ignore unrelated phase strings. */
const KNOWN_PHASES = new Set([
  "recon",
  "auth_detection",
  "api_discovery",
  "vuln_scan",
  "ai_testing",
  "verification",
  "reporting",
  "post_exploitation",
  "exploit",
])

/** Short tokens that must survive tokenisation in discovery. */
const SHORT_TOKENS = new Set([
  "xss",
  "ssrf",
  "idor",
  "bola",
  "bfla",
  "rce",
  "lfi",
  "xxe",
  "csrf",
  "ssti",
  "uaf",
  "cve",
  "cwe",
  "jwt",
  "ad",
  "smb",
  "c2",
  "osint",
  "aws",
  "gcp",
  "vpn",
  "waf",
  "api",
  "sql",
  "apt",
  "iot",
  "llm",
  "npm",
  "php",
  "gpo",
  "dns",
  "tls",
  "ssl",
  "rdp",
  "pop3",
  "imap",
])

interface DiscoveryOptions {
  maxSkills?: number
  minScore?: number
}

export class SkillDiscovery {
  private synonyms: Map<string, string[]> | undefined

  constructor(
    private readonly registry: SkillRegistry,
    private readonly options: DiscoveryOptions = {},
  ) {}

  /**
   * Rank the library against the current engagement context.
   *
   * Returns at most `maxSkills` selections above `minScore`. An empty result is
   * a normal outcome: Argus proceeds without a skill, using its own reasoning.
   */
  discover(
    context: SkillDiscoveryContext,
    filter?: {
      allow?: (record: SkillRecord) => boolean
      deniedReason?: (record: SkillRecord) => string
    },
  ): SkillDiscoveryResult {
    const maxSkills = clampInt(context.maxSkills ?? this.options.maxSkills ?? DEFAULT_MAX_SKILLS, 1, 10)
    const minScore = this.options.minScore ?? DEFAULT_MIN_SCORE
    const normalised = this.normaliseContext(context)
    const used = new Set(context.usedSkillIds ?? [])

    const candidates: SkillCandidate[] = []
    const skipped: Array<{ id: string; reason: string }> = []
    const excluded: Array<{ id: string; score: number; reason: string }> = []
    for (const record of this.registry.list()) {
      const missing = (record.requiresSkills ?? []).filter(
        (dependency) => !this.registry.hasSkill(dependency),
      )
      if (missing.length > 0) {
        skipped.push({
          id: record.id,
          reason: `requires unavailable skill(s): ${missing.join(", ")}`,
        })
        continue
      }
      const candidate = this.score(record, normalised, used)
      if (!candidate || candidate.score <= 0) continue
      if (filter?.allow && !filter.allow(record)) {
        if (candidate.score >= minScore) {
          excluded.push({
            id: record.id,
            score: candidate.score,
            reason: filter.deniedReason?.(record) ?? `skill ${record.id} is not available to this role`,
          })
        }
        continue
      }
      candidates.push(candidate)
    }

    candidates.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score
      // Stable tiebreak: elite/strong first, then library id.
      const tierRank = tierWeight(b.record.tier) - tierWeight(a.record.tier)
      if (tierRank !== 0) return tierRank
      return a.record.id.localeCompare(b.record.id)
    })
    excluded.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.id.localeCompare(b.id)))

    const selected: SkillSelection[] = []
    const seenClusters = new Set<string>()
    for (const candidate of candidates) {
      if (selected.length >= maxSkills) break
      if (candidate.score < minScore) break
      const clusterKey = `${candidate.record.category}::${candidate.record.cluster}`
      if (seenClusters.has(clusterKey)) continue
      seenClusters.add(clusterKey)
      selected.push({
        record: candidate.record,
        score: candidate.score,
        reason: explain(candidate),
        signals: candidate.signals,
      })
    }

    return {
      libraryVersion: this.registry.libraryVersion,
      selected,
      considered: candidates.length,
      skipped,
      excluded: excluded.slice(0, 10),
    }
  }

  /** Phase-scoped convenience used by the planner. */
  discoverForPhase(phase: string, context: Omit<SkillDiscoveryContext, "phase">): SkillDiscoveryResult {
    return this.discover({ ...context, phase })
  }

  private normaliseContext(context: SkillDiscoveryContext): NormalisedContext {
    const techStack = (context.techStack ?? []).map((t) => normaliseText(t)).filter(Boolean)
    const technologies = new Set(techStack.map(normaliseTechnology).filter(Boolean))
    const capabilities = (context.capabilities ?? []).map(normaliseCapability).filter(Boolean)
    const findings = (context.findings ?? []).map((f) =>
      normaliseText([f.title, f.subtype, f.description].filter(Boolean).join(" ")),
    )
    const hypotheses = (context.hypotheses ?? []).map((h) => normaliseText(h.description ?? ""))
    const observations = (context.observations ?? []).map((o) => normaliseText(o))
    const phase = context.phase && KNOWN_PHASES.has(context.phase) ? context.phase : undefined

    // The free-text corpus discovery matches keywords against. Target host words
    // are included so "graphql.example.com" contributes "graphql".
    const corpusParts = [
      context.target ?? "",
      ...techStack,
      ...findings,
      ...hypotheses,
      ...observations,
      ...capabilities,
      phase ?? "",
    ]
    const corpus = normaliseText(corpusParts.join(" ")).replace(/[^a-z0-9.+#/_\- ]/g, " ")
    const tokens = new Set(tokenize(corpus, SHORT_TOKENS))
    // Hyphenated/underscored words also match their space-separated form.
    for (const token of [...tokens]) {
      for (const part of token.split(/[-_]/)) if (part.length >= 3) tokens.add(part)
    }
    // Light morphology: "kerberoast" must find "kerberoasting", "fuzz" must
    // find "fuzzing". Only context tokens are expanded, so the index stays the
    // same size and matching remains deterministic.
    for (const variant of tokenVariants(tokens)) tokens.add(variant)

    return { techStack, technologies, capabilities, findings, hypotheses, observations, phase, tokens, corpus }
  }

  private score(record: SkillRecord, ctx: NormalisedContext, used: Set<string>): SkillCandidate | undefined {
    const signals: SkillSignal[] = []

    // ── Keyword overlap ──
    const matchedKeywords: string[] = []
    for (const keyword of record.keywords) {
      if (ctx.tokens.has(keyword)) matchedKeywords.push(keyword)
      if (matchedKeywords.length >= 8) break
    }
    if (matchedKeywords.length > 0) {
      signals.push({
        name: "keyword",
        weight: Math.min(matchedKeywords.length * 2, 12),
        detail: matchedKeywords.slice(0, 5).join(", "),
      })
    }

    // ── Synonym expansion (upstream RedCat synonym groups) ──
    const expansions = expandWithSynonyms(ctx.tokens, this.synonymMap())
    const matchedSynonyms: string[] = []
    for (const token of expansions) {
      if (ctx.tokens.has(token)) continue
      if (record.keywords.includes(token)) matchedSynonyms.push(token)
      if (matchedSynonyms.length >= 4) break
    }
    if (matchedSynonyms.length > 0) {
      signals.push({
        name: "synonym",
        weight: Math.min(matchedSynonyms.length * 1.5, 6),
        detail: matchedSynonyms.slice(0, 4).join(", "),
      })
    }

    // ── Technology match ──
    const techHits = record.technologies.filter((tech) => matchesContextPhrase(tech, ctx))
    if (techHits.length > 0) {
      signals.push({
        name: "technology",
        weight: Math.min(techHits.length * 8, 16),
        detail: techHits.slice(0, 4).join(", "),
      })
    }

    // ── Concept match (derived from findings, hypotheses, observations) ──
    const conceptHits = record.concepts.filter((concept) => conceptInContext(concept, ctx))
    if (conceptHits.length > 0) {
      signals.push({
        name: "concept",
        weight: Math.min(conceptHits.length * 8, 16),
        detail: conceptHits.slice(0, 4).join(", "),
      })
    }

    // ── Capability match (advisory association only) ──
    const capHits = record.relatedCapabilities.filter((cap) => ctx.capabilities.includes(normaliseCapability(cap)))
    if (capHits.length > 0) {
      signals.push({
        name: "capability",
        weight: Math.min(capHits.length * 6, 12),
        detail: capHits.slice(0, 4).join(", "),
      })
    }

    // ── Phase relevance ──
    if (ctx.phase && record.phases.includes(ctx.phase)) {
      signals.push({ name: "phase", weight: 5, detail: ctx.phase })
    }

    // ── Hypothesis-specific overlap ──
    if (ctx.hypotheses.length > 0) {
      const hypothesisText = ctx.hypotheses.join(" ")
      const hypothesisHits = record.keywords.filter((keyword) => keyword.length > 3 && hypothesisText.includes(keyword))
      if (hypothesisHits.length > 0) {
        signals.push({
          name: "hypothesis",
          weight: Math.min(hypothesisHits.length * 1.5, 6),
          detail: hypothesisHits.slice(0, 3).join(", "),
        })
      }
    }

    // ── Source quality: a weak tie to an elite skill beats a weak tie to a thin one ──
    const quality = tierWeight(record.tier) + Math.round((record.score / 30) * 2)
    signals.push({
      name: "quality",
      weight: quality,
      detail: `${record.tier} ${record.score}/30`,
    })

    let total = signals.reduce((sum, signal) => sum + signal.weight, 0)
    // An already-used skill is only reselected if nothing else competes.
    if (used.has(record.id)) {
      total -= 10
      signals.push({ name: "quality", weight: -10, detail: "already used in this engagement" })
    }
    if (total <= 0) return undefined
    const trimmed = capSignals(signals)
    return { record, score: Math.round(total * 100) / 100, signals: trimmed }
  }

  private synonymMap(): Map<string, string[]> {
    if (this.synonyms) return this.synonyms
    const path = join(this.registry.libraryRoot, "upstream", "data", "synonyms.tsv")
    const map = new Map<string, string[]>()
    try {
      const content = readFileSync(path, "utf-8")
      for (const line of content.split(/\r?\n/)) {
        if (!line.trim() || line.trim().startsWith("#")) continue
        const terms = line.split("\t").map((t) => t.trim().toLowerCase()).filter(Boolean)
        if (terms.length < 2) continue
        for (const term of terms) map.set(term, terms.filter((t) => t !== term))
      }
    } catch {
      // Synonyms are an enhancement only. Their absence must not disable discovery.
    }
    this.synonyms = map
    return map
  }
}

interface NormalisedContext {
  techStack: string[]
  /** Canonical technology keys, so `node.js` matches `nodejs` but `java` does not match `javascript`. */
  technologies: Set<string>
  capabilities: string[]
  findings: string[]
  hypotheses: string[]
  observations: string[]
  phase?: string
  tokens: Set<string>
  corpus: string
}

function normaliseCapability(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_")
}

function normaliseTechnology(value: string): string {
  const lower = value.trim().toLowerCase()
  const compact = lower.replace(/[^a-z0-9]/g, "")
  const aliases: Record<string, string> = {
    "node.js": "nodejs",
    nodejs: "nodejs",
    "next.js": "nextjs",
    nextjs: "nextjs",
    reactjs: "react",
    "vue.js": "vue",
    vuejs: "vue",
    ecmascript: "javascript",
  }
  return aliases[lower] ?? aliases[compact] ?? compact
}

function matchesContextPhrase(tech: string, ctx: NormalisedContext): boolean {
  // Canonical comparison first: `node.js` and `nodejs` are the same stack.
  if (ctx.technologies.has(normaliseTechnology(tech))) return true
  const phrase = tech.replace(/_/g, " ")
  // Everything else is a token-boundary match. Substring matching made `java`
  // match `javascript` and selected Java skills for JavaScript targets.
  return new RegExp(`(?<![a-z0-9])${escapeRegExp(phrase)}(?![a-z0-9])`).test(ctx.corpus)
}

function conceptInContext(concept: string, ctx: NormalisedContext): boolean {
  const phrase = concept.replace(/_/g, " ")
  if (ctx.corpus.includes(phrase)) return true
  if (ctx.tokens.has(concept)) return true
  const compact = concept.replace(/_/g, "")
  return ctx.tokens.has(compact)
}

function expandWithSynonyms(tokens: Set<string>, synonyms: Map<string, string[]>): string[] {
  const out = new Set<string>()
  for (const token of tokens) {
    for (const synonym of synonyms.get(token) ?? []) {
      // Synonym groups may hold multi-word terms; index them word by word.
      for (const part of synonym.split(/[\s/]+/)) if (part.length >= 3) out.add(part)
    }
  }
  return [...out]
}

/**
 * Generate cheap morphological variants of context tokens.
 *
 * Deterministic and bounded: it only ever runs over the (small) query token
 * set, never over every indexed keyword. This is what stops discovery from
 * being an exact-string matcher — "kerberoasting" is found by "kerberoast",
 * "fuzzing" by "fuzz" — without a stemmer dependency.
 */
function tokenVariants(tokens: Set<string>): string[] {
  const out: string[] = []
  for (const token of tokens) {
    if (token.length < 5) continue
    if (token.endsWith("ing")) out.push(token.slice(0, -3))
    if (token.endsWith("ed")) out.push(token.slice(0, -2))
    if (token.endsWith("es")) out.push(token.slice(0, -2))
    if (token.endsWith("s") && !token.endsWith("ss") && token.length > 4) out.push(token.slice(0, -1))
    out.push(`${token}ing`, `${token}ed`, `${token}s`)
  }
  return out.filter((variant) => variant.length >= 4)
}

function tierWeight(tier: string): number {
  switch (tier.toLowerCase()) {
    case "elite":
      return 3
    case "strong":
      return 2
    case "usable":
      return 1
    default:
      return 0
  }
}

function clampInt(value: number, min: number, max: number): number {
  const n = Math.trunc(Number(value))
  if (!Number.isFinite(n)) return min
  return Math.min(max, Math.max(min, n))
}

function capSignals(signals: SkillSignal[]): SkillSignal[] {
  return signals
    .filter((signal) => signal.weight !== 0)
    .sort((a, b) => b.weight - a.weight)
    .slice(0, MAX_SIGNALS_PER_CANDIDATE)
}

function explain(candidate: SkillCandidate): string {
  const parts = candidate.signals
    .filter((signal) => signal.weight > 0 && signal.name !== "quality")
    .slice(0, 3)
    .map((signal) => `${signal.name}: ${signal.detail}`)
  const quality = `tier ${candidate.record.tier} ${candidate.record.score}/30`
  const text = parts.length > 0 ? `${parts.join("; ")} (${quality})` : quality
  return text.length > 240 ? `${text.slice(0, 237)}...` : text
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}
