/**
 * Native capability discovery surface for Argus agents.
 *
 * Returns runtime-derived status for the tool registry:
 * - registered / enabled / installed / available;
 * - permitted / requires approval / denied, with the deciding rule;
 * - temporarily unavailable (circuit breaker) and executable in this context;
 * - explicit not_registered for unknown tool names.
 *
 * Every field is computed from live runtime state on each call. The tool never
 * executes another tool and never grants execution authority.
 */
import { Effect, Schema } from "effect"
import type { PermissionV1 } from "@opencode-ai/core/v1/permission"
import * as Tool from "./tool"
import { Agent } from "@/agent/agent"
import { REGISTRY_TOOL_SPECS } from "./argus-tools.specs.generated"
import {
  BUILTIN_TOOL_IDS,
  buildCapabilityCatalogue,
  capabilityForTool,
  filterCapabilities,
  suggestRegisteredTools,
  type CapabilityCatalogue,
} from "../argus/capabilities/catalog"
import {
  describeTwinjarIntegration,
  twinjarSnapshotFromExtra,
  twinjarToolName,
} from "../argus/integrations/twinjar"
import {
  describeRadiochronIntegration,
  radiochronSnapshotFromExtra,
  radiochronToolName,
} from "../argus/integrations/radiochron"
import {
  describeMcpadIntegration,
  mcpadSnapshotFromExtra,
  mcpadToolName,
} from "../argus/integrations/mcpad"
import {
  describePentesterIntegration,
  pentesterSnapshotFromExtra,
  pentesterToolName,
} from "../argus/integrations/pentester"

const DESCRIPTION = `Inspect what this agent can actually do in the current runtime.

Every answer comes live from the tool registry, this agent role's effective permissions (including inherited parent/session restrictions), local installation checks and the tool circuit breaker. It never executes a tool and never grants permission.

Actions:
- summary (default): counts and tool names by state (executable, requires approval, restricted to patterns, denied, unavailable, temporarily unavailable, disabled).
- list: per-tool status records; optional state filter (executable, requires_approval, restricted, denied, unavailable, temporarily_unavailable, disabled, all) and limit.
- inspect: full status for one tool id, including registered, enabled, installed, available, permitted, requires_approval, temporarily_unavailable, executable and the exact reason/rule. Unknown ids return state="not_registered" plus nearest registered names; never a fabricated capability.

Use this before claiming a tool is available, missing, denied or requires approval. Only a status with executable=true can run now; requires approval needs the user's permission; denied tools are not authorized for this role.`

export const Parameters = Schema.Struct({
  action: Schema.optional(
    Schema.String.annotate({
      description: "summary (default), list, or inspect",
    }),
  ),
  tool: Schema.optional(
    Schema.String.annotate({
      description: "Tool id to inspect (required for action=inspect)",
    }),
  ),
  state: Schema.optional(
    Schema.String.annotate({
      description:
        "Optional state filter for action=list: executable, requires_approval, restricted, denied, unavailable, temporarily_unavailable, disabled, or all",
    }),
  ),
  limit: Schema.optional(
    Schema.Number.annotate({
      description: "Maximum entries for action=list (1-200, default 100)",
    }),
  ),
})

type Metadata = {
  role: string
  action: string
  success: boolean
  total: number
  executable: number
}

type Extra = {
  toolIDs?: unknown
  enabledToolIDs?: unknown
  mcpToolIDs?: unknown
  effectivePermission?: unknown
  /** Snapshot of the `twinjar` MCP server state supplied by SessionTools. */
  twinjar?: unknown
  /** Snapshot of the `radiochron` MCP server state supplied by SessionTools. */
  radiochron?: unknown
  /** Snapshot of the `mcpad` MCP server state supplied by SessionTools. */
  mcpad?: unknown
  /** Snapshot of the `pentester` MCP server state supplied by SessionTools. */
  pentester?: unknown
}

function stringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  return value.map((item) => String(item))
}

function fallbackRegisteredTools(): string[] {
  return [...REGISTRY_TOOL_SPECS.map((spec) => spec.id), ...BUILTIN_TOOL_IDS]
}

function compact(entry: ReturnType<typeof capabilityForTool>) {
  return {
    tool: entry.tool,
    registered: entry.registered,
    source: entry.source,
    enabled: entry.enabled,
    installed: entry.installed,
    available: entry.available,
    permission: entry.permission,
    permission_key: entry.permission_key,
    permitted: entry.permitted,
    requires_approval: entry.requires_approval,
    pattern_scoped: entry.pattern_scoped,
    allowed_patterns: entry.allowed_patterns,
    approval_patterns: entry.approval_patterns,
    candidate_allowed_patterns: entry.candidate_allowed_patterns,
    candidate_approval_patterns: entry.candidate_approval_patterns,
    temporarily_unavailable: entry.temporarily_unavailable,
    executable: entry.executable,
    state: entry.state,
    reason: entry.reason,
    enabled_reason: entry.enabled_reason,
    permission_reason: entry.permission_reason,
    installation_reason: entry.installation_reason,
    availability_reason: entry.availability_reason,
    temporary_reason: entry.temporary_reason,
    patterns: entry.patterns,
    phases: entry.phases,
    risk: entry.risk,
    command_only: entry.command_only,
    required_env: entry.required_env,
    dependencies: entry.dependencies,
  }
}

function catalogueFrom(role: string, rules: PermissionV1.Ruleset, extra: Extra): CapabilityCatalogue {
  const registered = stringList(extra.toolIDs) ?? fallbackRegisteredTools()
  const enabled = stringList(extra.enabledToolIDs) ?? registered
  const mcpTools = stringList(extra.mcpToolIDs) ?? []
  return buildCapabilityCatalogue({
    role,
    rules,
    registeredTools: registered,
    enabledTools: enabled,
    mcpTools,
  })
}

export const ArgusCapabilitiesTool = Tool.define<typeof Parameters, Metadata, Agent.Service>(
  "argus-capabilities",
  Effect.gen(function* () {
    const agents = yield* Agent.Service

    return {
      description: DESCRIPTION,
      parameters: Parameters,
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          yield* ctx.ask({
            permission: "argus-capabilities",
            patterns: ["*"],
            always: ["*"],
            metadata: {},
          })

          const action = (params.action ?? "summary").trim().toLowerCase() || "summary"
          const extra = (ctx.extra ?? {}) as Extra
          const agent = yield* agents
            .get(ctx.agent)
            .pipe(Effect.catch(() => Effect.succeed(undefined as unknown as Agent.Info)))
          const rules = Array.isArray(extra.effectivePermission)
            ? (extra.effectivePermission as PermissionV1.Ruleset)
            : (agent?.permission ?? [])
          const catalogue = catalogueFrom(ctx.agent, rules, extra)
          const summary = catalogue.summary
          // Optional external integrations are reported from live MCP state and
          // local prerequisite probes, never presented as executable unless the
          // server is actually connected and the role permits the tool.
          const twinjar = describeTwinjarIntegration(twinjarSnapshotFromExtra(extra.twinjar))
          const radiochron = describeRadiochronIntegration(radiochronSnapshotFromExtra(extra.radiochron))
          const mcpad = describeMcpadIntegration(mcpadSnapshotFromExtra(extra.mcpad))
          const pentester = describePentesterIntegration(pentesterSnapshotFromExtra(extra.pentester))

          const result = (payload: Record<string, unknown>, success = true) => ({
            title: success
              ? `Argus capabilities — ${action} (${ctx.agent})`
              : `Argus capabilities — ${action} failed`,
            output: JSON.stringify({
              success,
              role: ctx.agent,
              source: "runtime",
              authorization: { grants_execution: false },
              integrations: { twinjar, radiochron, mcpad, pentester },
              ...payload,
            }),
            metadata: {
              role: ctx.agent,
              action,
              success,
              total: catalogue.tools.length,
              executable: summary.counts.executable,
            },
          })

          if (action === "summary") {
            return result({
              summary,
              tools_by_state: {
                executable: summary.executable,
                requires_approval: summary.requires_approval,
                restricted: summary.restricted,
                denied: summary.denied,
                unavailable: summary.unavailable,
                temporarily_unavailable: summary.temporarily_unavailable,
                disabled: summary.disabled,
              },
              hint: "Use action=list for per-tool status and reasons, or action=inspect with tool=<id> for one tool.",
            })
          }

          if (action === "list") {
            const state = (params.state ?? "all").trim() || "all"
            const limit = params.limit ?? 100
            const entries = filterCapabilities(catalogue, state, limit)
            const matching = state === "all" ? catalogue.tools.length : catalogue.tools.filter((e) => e.state === state).length
            return result({
              filter: state,
              total_matching: matching,
              returned: entries.length,
              tools: entries.map(compact),
            })
          }

          if (action === "inspect") {
            const tool = (params.tool ?? "").trim()
            if (!tool) {
              return result({ error: "tool is required for action=inspect" }, false)
            }
            const entry = capabilityForTool(catalogue, tool)
            const found = entry.registered
            const toolIntegrations = [
              { key: "twinjar", label: "Twinjar", match: twinjarToolName(tool) !== undefined, value: twinjar },
              {
                key: "radiochron",
                label: "Radiochron",
                match: radiochronToolName(tool) !== undefined,
                value: radiochron,
              },
              { key: "mcpad", label: "mcpAD", match: mcpadToolName(tool) !== undefined, value: mcpad },
              {
                key: "pentester",
                label: "Pentester MCP",
                match: pentesterToolName(tool) !== undefined,
                value: pentester,
              },
            ]
            const integration = !found ? toolIntegrations.find((item) => item.match) : undefined
            const integrationNote = integration ? { [integration.key]: integration.value } : {}
            return result({
              found,
              tool,
              capability: compact(entry),
              ...(found ? {} : { suggestions: suggestRegisteredTools(catalogue, tool) }),
              ...(found
                ? {}
                : {
                    error: integration
                      ? `Tool '${tool}' is not registered: ${integration.label} state is '${integration.value.state}' (${integration.value.reason})`
                      : `Tool '${tool}' is not registered.`,
                  }),
              ...integrationNote,
            })
          }

          return result(
            { error: `Unsupported action '${action}'. Use summary, list or inspect.` },
            false,
          )
        }),
    } satisfies Tool.DefWithoutID<typeof Parameters, Metadata>
  }),
)
