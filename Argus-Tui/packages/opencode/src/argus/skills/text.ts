/**
 * Text normalisation shared by the importer and deterministic discovery.
 *
 * Kept dependency-free so the importer and the runtime agree on tokenisation:
 * a keyword indexed at import time must match the query built at runtime.
 */

const STOPWORDS = new Set(
  `a an the and or of for to in on at by with from into over under this that these those is are be been being as it its
   use used using when whenever user users needs need work works working test testing skill skills technique techniques
   methodology guide approach step steps example examples note notes must should can may will`
    .split(/\s+/)
    .filter(Boolean),
)

export function normaliseText(text: string): string {
  return text.toLowerCase().replace(/\s+/g, " ").trim()
}

/**
 * Tokenise text for matching.
 *
 * Tokens shorter than four characters are dropped unless listed in
 * `shortTokens` (rce, xss, uaf, jwt, ...), so common words do not pollute the
 * index while security acronyms survive.
 */
export function tokenize(text: string, shortTokens: ReadonlySet<string>): string[] {
  const raw = normaliseText(text)
    .replace(/[^a-z0-9.+#/_\-\s]/g, " ")
    .split(/[\s/]+/)
  const out: string[] = []
  const seen = new Set<string>()
  for (const token of raw) {
    const t = token.replace(/^[-_.]+|[-_.]+$/g, "")
    if (t.length === 0) continue
    if (t.length < 4 && !shortTokens.has(t)) continue
    if (STOPWORDS.has(t)) continue
    if (seen.has(t)) continue
    seen.add(t)
    out.push(t)
  }
  return out
}
