/**
 * Resolve the child session a Task tool row opens.
 *
 * `metadata.sessionId` is the authoritative value, but transcripts written
 * before secret redaction learned to preserve Argus session references have it
 * replaced with `__REDACTED__`. Fall back to matching the child session by its
 * parent and deterministic title so those rows still open the subagent instead
 * of navigating to an invalid id and taking the TUI down.
 */
export function resolveSubagentSessionID(input: {
  recorded?: unknown
  description?: string
  agent?: string
  parentSessionID?: string
  sessions: readonly { id: string; parentID?: string; title?: string; time?: { created?: number } }[]
}): string | undefined {
  const recorded = typeof input.recorded === "string" ? input.recorded.trim() : ""
  if (/^ses_[0-9A-Za-z]{26}$/.test(recorded)) return recorded

  const description = typeof input.description === "string" ? input.description.trim() : ""
  if (!description) return undefined
  const agent = typeof input.agent === "string" ? input.agent.trim() : ""
  const prefix = agent ? `${description} (@${agent} subagent)` : `${description} (@`
  const candidates = input.sessions.filter((session) => {
    if (input.parentSessionID && session.parentID !== input.parentSessionID) return false
    if (typeof session.title !== "string") return false
    return agent ? session.title === prefix : session.title.startsWith(prefix) && session.title.includes(" subagent)")
  })
  return candidates.toSorted((a, b) => (b.time?.created ?? 0) - (a.time?.created ?? 0))[0]?.id
}
