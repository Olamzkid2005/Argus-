/**
 * Agent-callable execution-history API (Milestone 8).
 *
 * Reads the same stores as the TUI /history command and returns redacted,
 * structured history:
 *   Engagement → Sessions → Agent hierarchy → Tasks → Tool calls → Evidence → Results.
 * It also exposes prompt version/fingerprint, capability snapshots, skill
 * activations, collaboration events, SPEC/planner audit entries, repairs and
 * verifier verdicts. Read-only; export writes one redacted JSON file.
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { Effect, Schema } from "effect"
import * as Tool from "./tool"
import { Session } from "@/session/session"
import { EngagementStore } from "../argus/engagement/store"
import {
  resolveSessionBinding,
  type EngagementBinding,
  type SessionBindingStore,
} from "../argus/engagement/session-binding"
import {
  collectEngagementExtras,
  collectSupervisionHistory,
  exportSessionHistory,
  extractTimeline,
  filterHistory,
  formatSessionHistory,
  formatSessionList,
  resolveHistoryExportPath,
  summarizeSession,
  type HistorySession,
  type HistoryTimelineEvent,
  type SessionHistory,
} from "../argus/observability/history"

const DESCRIPTION = `Inspect engagement and session execution history (read-only).

Actions:
- list_sessions (default): list sessions with engagement binding, agent, prompt version/fingerprint, skill activation count and capability snapshot availability. Filters: engagement_id, session_id, agent, query, limit.
- session: full history for session_id — prompt/capability/skill metadata, agent hierarchy, timeline with tool inputs/outputs/errors/durations/retries, tasks/executions, findings/evidence, collaboration and repairs.
- engagement: summary for engagement_id — phases, tasks, executions, findings, evidence, free-flow tasks, collaboration discoveries/messages/agents/events, repairs, audit log and matching sessions.
- search: search sessions and timeline events by query/engagement_id/session_id/agent/tool/task.
- export: write one session's redacted history JSON to out (optional; must stay inside the ARGUS data dir/history/ export directory, which is the default).
History survives restarts because it reads persistent stores only; never use it to fabricate results.`

export const Parameters = Schema.Struct({
  action: Schema.optional(
    Schema.String.annotate({ description: "list_sessions (default), session, engagement, search or export" }),
  ),
  engagement_id: Schema.optional(Schema.String),
  session_id: Schema.optional(Schema.String),
  agent: Schema.optional(Schema.String),
  tool: Schema.optional(Schema.String),
  task: Schema.optional(Schema.String),
  query: Schema.optional(Schema.String),
  limit: Schema.optional(Schema.Number),
  out: Schema.optional(Schema.String),
})

type Metadata = {
  action: string
  success: boolean
  sessions?: number
  events?: number
}

export const ArgusHistoryTool = Tool.define<typeof Parameters, Metadata, Session.Service>(
  "argus-history",
  Effect.gen(function* () {
    const sessions = yield* Session.Service
    const bindingStore = sessions as unknown as SessionBindingStore

    const loadRawSessions = () =>
      sessions.listGlobal({ limit: 500 }).pipe(
        Effect.map((list) => list as unknown as Array<Record<string, any>>),
        Effect.catchCause(() => Effect.succeed([] as Array<Record<string, any>>)),
      )

    const loadMessages = (sessionID: string) =>
      sessions.messages({ sessionID: sessionID as any }).pipe(
        Effect.map((list) => list as unknown as Array<Record<string, any>>),
        Effect.catchCause(() => Effect.succeed([] as Array<Record<string, any>>)),
      )

    const buildSessionHistory = (
      sessionID: string,
      bound?: EngagementBinding,
    ): Effect.Effect<SessionHistory | undefined> =>
      Effect.gen(function* () {
        const rawAll = yield* loadRawSessions()
        const raw = rawAll.find((item) => item.id === sessionID)
        if (!raw) return undefined
        const session = summarizeSession(raw)
        const messages = yield* loadMessages(sessionID)
        const timeline = extractTimeline(messages)
        const children = rawAll
          .filter((item) => item.parentID === sessionID)
          .map((item) => summarizeSession(item))
          .filter((child) => !bound || child.engagementId === bound.engagementId)
        let engagement
        if (session.engagementId) {
          engagement = collectEngagementExtras(session.engagementId)
          engagement.supervision = yield* Effect.promise(() =>
            collectSupervisionHistory({ engagementId: session.engagementId!, sessionId: session.id }),
          )
        }
        return { session, timeline, children, engagement }
      })

    return {
      description: DESCRIPTION,
      parameters: Parameters,
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          yield* ctx.ask({
            permission: "argus-history",
            patterns: ["*"],
            always: ["*"],
            metadata: {},
          })

          const action = (params.action ?? "list_sessions").trim().toLowerCase() || "list_sessions"
          const engagementId = params.engagement_id?.trim() || undefined
          const sessionId = params.session_id?.trim() || undefined
          const agent = params.agent?.trim() || undefined
          const tool = params.tool?.trim() || undefined
          const task = params.task?.trim() || undefined
          const query = params.query?.trim() || undefined
          const limit = Math.max(1, Math.min(params.limit ?? 50, 200))

          const resolvedBinding = yield* resolveSessionBinding(bindingStore, ctx.sessionID).pipe(
            Effect.map((value) => ({ ok: true as const, value })),
            Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
          )
          if (!resolvedBinding.ok) {
            return {
              title: "Argus history refused",
              output: JSON.stringify({ success: false, error: resolvedBinding.error.message }, null, 2),
              metadata: { action, success: false },
            }
          }
          const bound = resolvedBinding.value
          const refused = (error: string) => ({
            title: "Argus history refused",
            output: JSON.stringify({ success: false, error }, null, 2),
            metadata: { action, success: false },
          })

          const result = (payload: Record<string, unknown>, title: string, metadata: Metadata) => ({
            title,
            output: JSON.stringify({ success: true, ...payload }, null, 2),
            metadata,
          })

          if (action === "session") {
            if (!sessionId) {
              return {
                title: "Argus history — session_id required",
                output: JSON.stringify({ success: false, error: "session_id is required for action=session" }, null, 2),
                metadata: { action, success: false },
              }
            }
            const history = yield* buildSessionHistory(sessionId, bound)
            if (!history) {
              return {
                title: `Argus history — session ${sessionId} not found`,
                output: JSON.stringify({ success: false, error: `session '${sessionId}' not found` }, null, 2),
                metadata: { action, success: false },
              }
            }
            if (bound && history.session.engagementId !== bound.engagementId) {
              return refused(`session '${sessionId}' does not belong to engagement ${bound.engagementId}`)
            }
            if (!bound && sessionId !== ctx.sessionID) {
              return refused("this session is not bound to an engagement; only the current session can be read")
            }
            const filtered = filterHistory(history, {
              ...(engagementId ? { engagementId } : {}),
              ...(agent ? { agent } : {}),
              ...(tool ? { event: tool } : {}),
              ...(task ? { task } : {}),
              ...(query ? { query } : {}),
            })
            return result(
              {
                action,
                session: filtered.session,
                children: filtered.children,
                timeline: filtered.timeline,
                engagement: filtered.engagement,
                formatted: formatSessionHistory(filtered),
              },
              `Argus history — ${sessionId} (${filtered.timeline.length} event(s))`,
              { action, success: true, events: filtered.timeline.length },
            )
          }

          if (action === "engagement") {
            if (!engagementId) {
              return {
                title: "Argus history — engagement_id required",
                output: JSON.stringify({ success: false, error: "engagement_id is required for action=engagement" }, null, 2),
                metadata: { action, success: false },
              }
            }
            if (!bound) {
              return refused("this session is not bound to an engagement")
            }
            if (engagementId !== bound.engagementId) {
              return refused(`engagement '${engagementId}' does not match engagement ${bound.engagementId} bound to this session`)
            }
            const rawAll = yield* loadRawSessions()
            const summaries = rawAll.map(summarizeSession)
            const boundSessions = summaries.filter((session) => session.engagementId === engagementId)
            const extras = collectEngagementExtras(engagementId)
            extras.supervision = yield* Effect.promise(() =>
              collectSupervisionHistory({ engagementId, sessionId: sessionId ?? "" }),
            )
            const filteredSessions = sessionId
              ? boundSessions.filter((session) => session.id === sessionId)
              : boundSessions
            return result(
              {
                action,
                engagement_id: engagementId,
                sessions: filteredSessions,
                summary: formatSessionList(filteredSessions),
                ...extras,
              },
              `Argus history — engagement ${engagementId}`,
              { action, success: true, sessions: filteredSessions.length },
            )
          }

          if (action === "search") {
            if (!query && !agent && !tool && !task && !engagementId && !sessionId) {
              return {
                title: "Argus history — search needs a filter",
                output: JSON.stringify(
                  { success: false, error: "search requires query/engagement_id/session_id/agent/tool/task" },
                  null,
                  2,
                ),
                metadata: { action, success: false },
              }
            }
            if (bound && engagementId && engagementId !== bound.engagementId) {
              return refused(`engagement '${engagementId}' does not match engagement ${bound.engagementId} bound to this session`)
            }
            if (bound && sessionId && sessionId !== ctx.sessionID) {
              // A child session of this session may have the same inherited binding.
              const rawSession = (yield* loadRawSessions()).find((item) => item.id === sessionId)
              if (!rawSession || summarizeSession(rawSession).engagementId !== bound.engagementId) {
                return refused(`session '${sessionId}' does not belong to engagement ${bound.engagementId}`)
              }
            }
            if (!bound && sessionId && sessionId !== ctx.sessionID) {
              return refused("this session is not bound to an engagement; only the current session can be read")
            }
            const rawAll = yield* loadRawSessions()
            const summaries = rawAll.map(summarizeSession)
            const candidates = summaries.filter((session) => {
              if (bound && session.engagementId !== bound.engagementId) return false
              if (!bound && session.id !== ctx.sessionID) return false
              if (engagementId && session.engagementId !== engagementId) return false
              if (sessionId && session.id !== sessionId) return false
              if (agent && (session.agent ?? "").toLowerCase() !== agent.toLowerCase()) return false
              return true
            })
            const sessionMatches: HistorySession[] = []
            const eventMatches: Array<{ sessionID: string; event: HistoryTimelineEvent }> = []
            const lowerQuery = query?.toLowerCase()
            for (const session of candidates.slice(0, 25)) {
              if (!lowerQuery || !tool || !task) {
                const haystack = [
                  session.id,
                  session.title,
                  session.agent ?? "",
                  session.engagementId ?? "",
                  session.engagementTarget ?? "",
                  session.promptVersion ?? "",
                  session.promptFingerprint ?? "",
                ]
                  .join(" ")
                  .toLowerCase()
                if (!lowerQuery || haystack.includes(lowerQuery)) sessionMatches.push(session)
              }
              const messages = yield* loadMessages(session.id)
              const timeline = filterHistory(
                { session, timeline: extractTimeline(messages), children: [] },
                {
                  ...(agent ? { agent } : {}),
                  ...(tool ? { event: tool } : {}),
                  ...(task ? { task } : {}),
                  ...(query ? { query } : {}),
                },
              ).timeline
              for (const event of timeline) eventMatches.push({ sessionID: session.id, event })
            }
            return result(
              {
                action,
                filter: { engagement_id: engagementId, session_id: sessionId, agent, tool, task, query },
                sessions: sessionMatches.slice(0, limit),
                events: eventMatches.slice(0, limit),
              },
              `Argus history search — ${sessionMatches.length} session(s), ${eventMatches.length} event(s)`,
              { action, success: true, sessions: sessionMatches.length, events: eventMatches.length },
            )
          }

          if (action === "export") {
            if (!sessionId) {
              return {
                title: "Argus history — session_id required",
                output: JSON.stringify({ success: false, error: "session_id is required for action=export" }, null, 2),
                metadata: { action, success: false },
              }
            }
            if (!bound && sessionId !== ctx.sessionID) {
              return refused("this session is not bound to an engagement; only the current session can be exported")
            }
            const history = yield* buildSessionHistory(sessionId, bound)
            if (!history) {
              return {
                title: `Argus history — session ${sessionId} not found`,
                output: JSON.stringify({ success: false, error: `session '${sessionId}' not found` }, null, 2),
                metadata: { action, success: false },
              }
            }
            if (bound && history.session.engagementId !== bound.engagementId) {
              return refused(`session '${sessionId}' does not belong to engagement ${bound.engagementId}`)
            }
            const target = resolveHistoryExportPath(sessionId, params.out)
            if (!target.ok) return refused(target.error)
            const out = target.path
            try {
              mkdirSync(dirname(out), { recursive: true })
              writeFileSync(out, exportSessionHistory(history), "utf-8")
            } catch (error) {
              return {
                title: "Argus history export failed",
                output: JSON.stringify(
                  { success: false, error: error instanceof Error ? error.message : String(error) },
                  null,
                  2,
                ),
                metadata: { action, success: false },
              }
            }
            return result(
              { action, session_id: sessionId, path: out, events: history.timeline.length, redacted: true },
              `Argus history exported — ${out}`,
              { action, success: true, events: history.timeline.length },
            )
          }

          if (action !== "list_sessions") {
            return {
              title: "Argus history — unsupported action",
              output: JSON.stringify(
                { success: false, error: `Unsupported action '${action}'. Use list_sessions, session, engagement, search or export.` },
                null,
                2,
              ),
              metadata: { action, success: false },
            }
          }

          if (bound && engagementId && engagementId !== bound.engagementId) {
            return refused(`engagement '${engagementId}' does not match engagement ${bound.engagementId} bound to this session`)
          }
          if (bound && sessionId && sessionId !== ctx.sessionID) {
            const rawSession = (yield* loadRawSessions()).find((item) => item.id === sessionId)
            if (!rawSession || summarizeSession(rawSession).engagementId !== bound.engagementId) {
              return refused(`session '${sessionId}' does not belong to engagement ${bound.engagementId}`)
            }
          }
          if (!bound && sessionId && sessionId !== ctx.sessionID) {
            return refused("this session is not bound to an engagement; only the current session can be read")
          }
          const rawAll = yield* loadRawSessions()
          const summaries = rawAll.map(summarizeSession).filter((session) => {
            if (bound && session.engagementId !== bound.engagementId) return false
            if (!bound && session.id !== ctx.sessionID) return false
            if (engagementId && session.engagementId !== engagementId) return false
            if (sessionId && session.id !== sessionId) return false
            if (agent && (session.agent ?? "").toLowerCase() !== agent.toLowerCase()) return false
            if (query) {
              const haystack = [
                session.id,
                session.title,
                session.agent ?? "",
                session.engagementId ?? "",
                session.engagementTarget ?? "",
                session.promptVersion ?? "",
                session.promptFingerprint ?? "",
              ]
                .join(" ")
                .toLowerCase()
              if (!haystack.includes(query.toLowerCase())) return false
            }
            return true
          })
          const limited = summaries.slice(0, limit)
          return result(
            {
              action,
              total: summaries.length,
              returned: limited.length,
              sessions: limited,
              summary: formatSessionList(limited),
            },
            `Argus history — ${limited.length} session(s)`,
            { action, success: true, sessions: limited.length },
          )
        }),
    } satisfies Tool.DefWithoutID<typeof Parameters, Metadata>
  }),
)
