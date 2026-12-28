/**
 * Short-lived cache for the automatic pre-recon brief.
 *
 * Kept separate from auto-brief.ts so the argus-intelligence tool can clear
 * the cache after it learns/recalls new engagement knowledge without creating
 * a circular import.
 */

const DEFAULT_TTL_MS = 120_000
let cache: { key: string; at: number; text: string } | undefined

export function autoBriefCacheTtlMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.ARGUS_AUTO_BRIEF_CACHE_MS ?? "").trim()
  if (raw === "") return DEFAULT_TTL_MS
  const value = Number(raw)
  return Number.isFinite(value) && value >= 0 ? Math.min(value, 10 * 60_000) : DEFAULT_TTL_MS
}

export function readAutoBriefCache(
  key: string,
  options?: { now?: number; ttlMs?: number },
): string | undefined {
  if (!cache || cache.key !== key) return undefined
  const now = options?.now ?? Date.now()
  const ttl = options?.ttlMs ?? autoBriefCacheTtlMs()
  if (ttl <= 0) return undefined
  if (now - cache.at >= ttl) return undefined
  return cache.text
}

export function writeAutoBriefCache(key: string, text: string, now = Date.now()): void {
  cache = { key, at: now, text }
}

export function clearAutoBriefCache(): void {
  cache = undefined
}
