/**
 * Argus TUI Slash Commands
 *
 * These commands are registered with the OpenCode keymap/command system
 * so they appear in the TUI's autocomplete when the user types "/".
 *
 * Commands:
 *   /assess    — Run a full assessment against a target
 *   /blitz     — Run an assessment with adaptive multi-agent execution
 *   /doctor    — Run health checks
 *   /recon     — Run reconnaissance workflow
 *   /verify    — Browser-verify a finding
 *   /report    — Generate a report for an engagement
 *   /resume    — Resume a paused engagement
 *   /recommend — Submit a structured work recommendation (pending task)
 *   /reconcile — Reconcile an UNKNOWN_OUTCOME task execution
 *   /evidence  — Browse captured evidence
 *   /findings  — Show findings for the current engagement
 *   /engagements — List saved engagements
 *   /tools     — Show registered MCP tools and capabilities
 *   /workflows — Show loaded workflow definitions
 *   /config    — Open the interactive configuration editor
 *   /status    — Show system status
 */

import { navigateTo } from "./tui/navigator"
import { MCP_WORKER_PATH } from "./shared/path"
import { parseAssessmentArgs, type AssessmentRequest } from "./assessment/service"
import type { ToolDefinition } from "./bridge/types"
import type { HistoryProvider } from "./observability/history"

export interface TuiCommandContext {
  /** Originating session, when the command runs inside one. */
  sessionID?: string
  /** Bind an engagement to the originating session through the server authority. */
  bindEngagement?: (
    engagementId: string,
    target: string,
    source?: "assess" | "recon" | "blitz" | "freeform",
  ) => Promise<void>
  /** Open a free-form engagement for target and bind it to the originating session. */
  ensureEngagement?: (target: string) => Promise<{ engagementId: string; target: string }>
  /** Session/message reader for /history. */
  history?: HistoryProvider
  /** Authoritative session reader used for Free-flow mission eligibility. */
  readSession?: () => Promise<{ id: string; metadata?: Record<string, unknown> } | undefined>
  /** Execute one mission cycle through the real Free-flow prompt path. */
  runMissionCycle?: (input: import("./mission/types").MissionCycleExecutorInput) => Promise<import("./mission/types").MissionCycleResult>
  /** Post a non-model notice into the session transcript. */
  notify?: (text: string, record?: import("./mission/types").MissionRecord) => void | Promise<void>
}

type AssessmentLauncher = (
  request: AssessmentRequest,
  options?: import("./tui/assessment-run").TuiAssessmentOptions,
) => Promise<import("./tui/assessment-run").TuiAssessmentOutcome>

// Kept lazy so CLI help does not load the whole workflow runner.
const defaultAssessmentLauncher: AssessmentLauncher = async (request, options) => {
  const { runTuiAssessment } = await import("./tui/assessment-run")
  return runTuiAssessment(request, options ?? {})
}

/**
 * Test seam: assess/recon handlers launch through the shared assessment
 * service. Tests inject a fake so they never start a real workflow.
 */
let assessmentLauncher = defaultAssessmentLauncher

export function setAssessmentLauncher(launcher: AssessmentLauncher | undefined): void {
  assessmentLauncher = launcher ?? defaultAssessmentLauncher
}

export interface ArgusTuiCommand {
  /** Unique command name (without leading /) */
  name: string
  /** Human-readable title for the palette */
  title: string
  /** Short description for autocomplete */
  description: string
  /** Slash alias(es) */
  slashes: string[]
  /** Whether the command expects a target argument */
  needsTarget: boolean
  /** The handler — receives the full argument string and optional TUI context */
  handler: (args: string, context?: TuiCommandContext) => Promise<string>
}

const commands: ArgusTuiCommand[] = [
  {
    name: "assess",
    title: "Run security assessment",
    description: "Run a full autonomous security assessment against a target URL",
    slashes: ["assess", "scan"],
    needsTarget: true,
    handler: async (args: string, context?: TuiCommandContext) => {
      const { target, cacheMode } = parseAssessmentArgs(args)
      if (!target) return "Usage: /assess <target> [--no-cache] [--refresh-cache]"
      const outcome = await assessmentLauncher(
        { target, mode: "assess", cacheMode },
        context?.bindEngagement
          ? { onEngagement: (engagement) => context.bindEngagement!(engagement.id, engagement.target, "assess") }
          : undefined,
      )
      if (!outcome.result.success) throw new Error(outcome.result.error ?? "Assessment failed")
      return `Assessment completed against ${target}${cacheMode === "no_cache" ? " (no cache)" : cacheMode === "refresh" ? " (refresh cache)" : ""}`
    },
  },
  {
    name: "blitz",
    title: "Run adaptive Blitz assessment",
    description: "Run a full assessment where the LLM decides how many specialist subagents each phase needs",
    slashes: ["blitz"],
    needsTarget: true,
    handler: async (args: string, context?: TuiCommandContext) => {
      const { target, cacheMode } = parseAssessmentArgs(args)
      if (!target) return "Usage: /blitz <target> [--no-cache] [--refresh-cache]"
      const outcome = await assessmentLauncher(
        { target, mode: "blitz", cacheMode },
        context?.bindEngagement
          ? { onEngagement: (engagement) => context.bindEngagement!(engagement.id, engagement.target, "blitz") }
          : undefined,
      )
      const degradations = outcome.result.degradations ?? []
      const suffix = cacheMode === "no_cache" ? " (no cache)" : cacheMode === "refresh" ? " (refresh cache)" : ""
      if (!outcome.result.success) {
        throw new Error(outcome.result.error ?? "Blitz assessment failed")
      }
      // A run whose adaptive orchestration never activated is degradations, not
      // a silent success: say so in the same line the operator reads.
      return degradations.length > 0
        ? `Blitz assessment completed against ${target}${suffix} with ${degradations.length} degraded step(s): ${degradations.slice(0, 3).join("; ")}`
        : `Blitz assessment completed against ${target}${suffix}`
    },
  },
  {
    name: "doctor",
    title: "Run health checks",
    description: "Run comprehensive health checks on the Argus runtime",
    slashes: ["doctor", "health"],
    needsTarget: false,
    handler: async () => {
      const { doctorCommand } = await import("./commands/doctor")
      // Reuse the TUI's worker across /doctor runs instead of paying its full
      // startup cost every time.
      const results = await doctorCommand({ sharedWorker: true })
      let output = ""
      let passes = 0, warns = 0, fails = 0
      for (const r of results) {
        const icon = r.status === "PASS" ? "✓" : r.status === "WARN" ? "⚠" : "✗"
        output += `${icon} [${r.name}] ${r.message}\n`
        if (r.status === "PASS") passes++
        else if (r.status === "WARN") warns++
        else fails++
      }
      output += `\n${passes} passed, ${warns} warnings, ${fails} failed`
      return output
    },
  },
  {
    name: "recon",
    title: "Run reconnaissance",
    description: "Run reconnaissance workflow against a target",
    slashes: ["recon"],
    needsTarget: true,
    handler: async (args: string, context?: TuiCommandContext) => {
      const { target, cacheMode } = parseAssessmentArgs(args)
      if (!target) return "Usage: /recon <target> [--no-cache] [--refresh-cache]"
      const outcome = await assessmentLauncher(
        { target, mode: "recon", cacheMode },
        context?.bindEngagement
          ? { onEngagement: (engagement) => context.bindEngagement!(engagement.id, engagement.target, "recon") }
          : undefined,
      )
      if (!outcome.result.success) throw new Error(outcome.result.error ?? "Recon failed")
      return `Recon completed against ${target}${cacheMode === "no_cache" ? " (no cache)" : cacheMode === "refresh" ? " (refresh cache)" : ""}`
    },
  },
  {
    name: "stop",
    title: "Stop the running assessment",
    description: "Request a cooperative stop at the next phase boundary",
    slashes: ["stop"],
    needsTarget: false,
    handler: async () => {
      const { requestAssessmentStop } = await import("./tui/assessment-run")
      return requestAssessmentStop()
        ? "Stop requested — the current phase finishes, then Argus stops."
        : "No assessment is running."
    },
  },
  {
    name: "mission",
    title: "Persistent mission mode",
    description: "Run a persistent, intelligence-driven mission in this Free-flow session (/mission start <objective>)",
    slashes: ["mission"],
    needsTarget: false,
    handler: async (args: string, context?: TuiCommandContext) => {
      const { missionCommand } = await import("./commands/mission")
      return await missionCommand(args, context)
    },
  },
  {
    name: "status",
    title: "Show system status",
    description: "Show MCP worker status, tool count, and system health",
    slashes: ["status"],
    needsTarget: false,
    handler: async () => {
      const { doctorCommand } = await import("./commands/doctor")
      const results = await doctorCommand({ sharedWorker: true })
      const mcpResult = results.find((r) => r.name === "MCP Worker")
      const toolResult = results.find((r) => r.name === "Toolchain")
      const dbResult = results.find((r) => r.name === "Database")
      return [
        "╔══════════════════════════════════════╗",
        "║         ARGUS System Status          ║",
        "╚══════════════════════════════════════╝",
        "",
        `  MCP Worker:  ${mcpResult?.status === "PASS" ? "✓ Connected" : "✗ " + (mcpResult?.message ?? "Unknown")}`,
        `  Tools:       ${toolResult?.message ?? "Unknown"}`,
        `  Database:    ${dbResult?.message ?? "Unknown"}`,
        `  Runtime:     ${process.versions.bun ? `Bun ${process.versions.bun}` : `Node.js ${process.version}`}`,
      ].join("\n")
    },
  },
  {
    name: "findings",
    title: "Show findings",
    description: "Browse findings from the current or most recent engagement",
    slashes: ["findings"],
    needsTarget: false,
    handler: async (args = "") => {
      const { EngagementStore } = await import("./engagement/store")
      const store = new EngagementStore()
      const engagements = store.listEngagements()
      if (engagements.length === 0) return "No engagements found."
      // Accept optional engagement ID (e.g., /findings ENG-001)
      const engId = args.trim().toUpperCase() || engagements[0].id
      const eng = store.getEngagement(engId)
      if (!eng) return `Engagement ${engId} not found.`
      const findings = store.getFindings(engId)
      if (findings.length === 0) return `Engagement ${engId} has no findings yet. Assessment may still be running.`
      navigateTo({ type: "findings", engagementId: engId })
      return `Opened findings for ${engId} (${eng.target}).`
    },
  },
  {
    name: "engagements",
    title: "List engagements",
    description: "List all saved engagements/assessments",
    slashes: ["engagements"],
    needsTarget: false,
    handler: async () => {
      const { EngagementStore } = await import("./engagement/store")
      const store = new EngagementStore()
      const engagements = store.listEngagements()
      if (engagements.length === 0) return "No engagements found."
      navigateTo({ type: "engagements" })
      return "Opened engagements list. Select one with Enter to view details."
    },
  },
  {
    name: "tools",
    title: "Show registered tools",
    description: "Show all registered MCP tools and their capabilities",
    slashes: ["tools"],
    needsTarget: false,
    handler: async () => {
      // Use cached tool list if available — spawning a fresh Python worker every
      // invocation takes 2-5s and kills the running worker if one is mid-scan.
      if (_cachedTools && _cachedTools.length > 0) {
        return formatToolList(_cachedTools)
      }
      const wp = MCP_WORKER_PATH
      // Test seam: allows tests to inject a fake bridge instead of spawning a
      // real Python MCP worker (which requires the full Python dependency tree).
      if (_toolsBridgeFactory) {
        const bridge = _toolsBridgeFactory(wp)
        let toolDefs: ToolDefinition[] = []
        try {
          await bridge.connect()
          toolDefs = await bridge.getTools()
          _cachedTools = toolDefs
        } finally {
          await bridge.disconnect()
        }
        return formatToolList(toolDefs)
      }
      const { existsSync } = await import("fs")
      if (!existsSync(wp)) return "MCP worker not found. Run `argus doctor` to check setup."
      // Share the worker with /doctor and /status: it is already connected and
      // stays alive, so this command is a single list_tools round-trip.
      const { acquireSharedWorker, disposeSharedWorkers } = await import("./bridge/shared-worker")
      let toolDefs: ToolDefinition[] = []
      try {
        const bridge = await acquireSharedWorker({ workersPath: wp })
        toolDefs = await bridge.getTools()
        _cachedTools = toolDefs
      } catch (error) {
        await disposeSharedWorkers().catch(() => {})
        throw error
      }
      return formatToolList(toolDefs)
    },
  },
  {
    name: "workflows",
    title: "Show workflows",
    description: "Show loaded workflow definitions",
    slashes: ["workflows"],
    needsTarget: false,
    handler: async () => {
      const { WorkflowRegistry } = await import("./workflows/registry")
      const { join } = await import("path")
      const { fileURLToPath } = await import("url")
      const dir = typeof __dirname !== "undefined" ? __dirname : fileURLToPath(new URL(".", import.meta.url))
      const workflowsDir = join(dir, "./workflows")
      const registry = new WorkflowRegistry(workflowsDir)
      const workflows = registry.loadAll()
      let output = `Workflows (${workflows.length}):\n${"=".repeat(50)}\n`
      for (const w of workflows) {
        output += `\n  ${w.name}: ${w.label} — ${w.phases.length} phase(s)`
        for (const p of w.phases) {
          output += `\n    ${p.name}: ${p.required_capabilities.join(", ")} (${p.execution})`
        }
      }
      return output
    },
  },
  {
    name: "config",
    title: "Open configuration",
    description: "Open the interactive configuration editor (/config [query], --cli for the text listing)",
    slashes: ["config"],
    needsTarget: false,
    handler: async (args = "") => {
      const { configCommand } = await import("./commands/config")
      return await configCommand(args.trim() || undefined)
    },
  },
  {
    name: "spec",
    title: "Show SPEC experiences",
    description: "Inspect the SPEC experience catalogue (read-only)",
    slashes: ["spec"],
    needsTarget: false,
    handler: async (args = "") => {
      const { specCommand } = await import("./commands/spec")
      return await specCommand(args)
    },
  },
  {
    name: "flows",
    title: "Flow operations",
    description: "Approve/run business flows, provisioning, rate-limit bursts and gates",
    slashes: ["flows"],
    needsTarget: false,
    handler: async (args = "") => {
      const { flowsCommand } = await import("./commands/flows")
      return await flowsCommand(args)
    },
  },
  {
    name: "report",
    title: "Generate report",
    description: "Generate a report for an engagement or the most recent one",
    slashes: ["report"],
    needsTarget: false,
    handler: async (args = "") => {
      const { EngagementStore } = await import("./engagement/store")
      const store = new EngagementStore()

      // Parse optional --format flag and engagement ID from args
      // Examples:
      //   /report                          → latest, markdown
      //   /report ENG-001                  → ENG-001, markdown
      //   /report --format json            → latest, json
      //   /report ENG-001 --format sarif   → ENG-001, sarif
      const validFormats = ["markdown", "json", "html", "sarif"] as const
      type ReportFormat = (typeof validFormats)[number]

      let warnings: string[] = []
      let format: ReportFormat = "markdown"
      let engId: string | undefined

      const tokens = args.trim().split(/\s+/).filter(Boolean)
      for (let i = 0; i < tokens.length; i++) {
        if (tokens[i] === "--format" && i + 1 < tokens.length) {
          const fmt = tokens[++i].toLowerCase()
          if (validFormats.includes(fmt as ReportFormat)) {
            format = fmt as ReportFormat
          } else {
            warnings.push(`Unknown format "${fmt}". Valid formats: ${validFormats.join(", ")}. Falling back to "${format}".`)
          }
        } else if (!tokens[i].startsWith("--")) {
          engId = tokens[i].toUpperCase()
        }
      }

      const engagements = store.listEngagements()
      if (engagements.length === 0) return "No engagements found. Run /assess first."

      engId = engId || engagements[0].id
      const eng = store.getEngagement(engId)
      if (!eng) return `Engagement ${engId} not found.`

      // Wire progress to ScanStore so ScanDashboard shows analysis progress.
      // Pass engagementId so analysis_progress events route to the correct
      // engagement in ScanStore rather than mutating whatever is active.
      const { createScanStoreWriter } = await import("./tui/scan-store-writer")
      const onProgress = createScanStoreWriter(engId)

      const { Feature, getFeatureFlags } = await import("./config/feature-flags")
      const useLLM = getFeatureFlags().isEnabled(Feature.LLM_FINDING_ANALYSIS)

      const { reportCommand } = await import("./commands/report")
      const report = await reportCommand(engId, format, store, onProgress, useLLM)
      return warnings.length > 0 ? warnings.join("\n") + "\n\n" + report : report
    },
  },
  {
    name: "resume",
    title: "Resume an engagement",
    description: "Resume a paused engagement from its saved checkpoint",
    slashes: ["resume"],
    needsTarget: true,
    handler: async (args: string) => {
      const input = args.trim()
      if (!input) return "Usage: /resume <engagement-id | session-id>"
      // Session ids (`ses_...`) are case-sensitive; any other argument is an
      // engagement id and is normalized to the uppercase `ENG-` form.
      if (input.startsWith("ses_")) {
        navigateTo({ type: "session", sessionID: input })
        return `Resumed session ${input}`
      }
      const engagementId = input.toUpperCase()
      // Route progress into the scan dashboard like /report does, so a long
      // resume does not spray cliProgress lines onto stderr mid-TUI.
      const { createScanStoreWriter } = await import("./tui/scan-store-writer")
      const write = createScanStoreWriter(engagementId)
      // resumeCommand's emit also accepts plain strings (its CLI default);
      // the dashboard only understands structured ProgressEvents.
      const onProgress = (event: Parameters<typeof write>[0] | string) => {
        if (typeof event !== "string") write(event)
      }
      const { resumeCommand } = await import("./commands/resume")
      return await resumeCommand(engagementId, { onProgress })
    },
  },
  {
    name: "recommend",
    title: "Submit a work recommendation",
    description: "Submit a structured recommendation as a pending task for an engagement",
    slashes: ["recommend"],
    needsTarget: false,
    handler: async (args: string) => {
      const { parseRecommendArgs, recommendCommand, formatRecommendResult } = await import("./commands/recommend")
      const parsed = parseRecommendArgs(args)
      if (parsed.error || !parsed.engagementId || !parsed.options) {
        return parsed.error ?? "Usage: /recommend <engagement-id> <objective>"
      }
      const result = await recommendCommand(parsed.engagementId, parsed.options)
      return formatRecommendResult(result)
    },
  },
  {
    name: "reconcile",
    title: "Reconcile an uncertain task execution",
    description: "Record an operator reconciliation for an UNKNOWN_OUTCOME attempt so the task can retry",
    slashes: ["reconcile"],
    needsTarget: false,
    handler: async (args: string) => {
      const tokens = args.trim().split(/\s+/).filter(Boolean)
      if (tokens.length < 3) {
        return "Usage: /reconcile <engagement-id> <execution-id> <confirmed_not_applied|confirmed_applied|confirmed_safe_to_retry> [detail]"
      }
      const [engagementId, executionId, outcome, ...detailParts] = tokens
      const { reconcileCommand, formatReconcileResult } = await import("./commands/reconcile")
      const result = await reconcileCommand(
        engagementId,
        executionId,
        outcome as import("./commands/reconcile").ReconcileOutcome,
        detailParts.join(" ") || undefined,
      )
      return formatReconcileResult(result)
    },
  },
  {
    name: "history",
    title: "Show execution history",
    description: "Browse/search/export engagement and session execution history (sessions, agents, tasks, tools, evidence, skills, repairs)",
    slashes: ["history"],
    needsTarget: false,
    handler: async (args: string, context?: TuiCommandContext) => {
      const { historyCommand } = await import("./commands/history")
      return await historyCommand(args, context?.history)
    },
  },
  {
    name: "repairs",
    title: "Show autonomous repairs",
    description: "List repair activity/verifier verdicts; approve or reject an unmerged repair integration",
    slashes: ["repairs"],
    needsTarget: false,
    handler: async (args: string) => {
      const { listRepairActivity, getRepairActivity, recordRepairApproval } = await import(
        "./repair/autonomous"
      )
      const tokens = args.trim().split(/\s+/).filter(Boolean)
      const action = (tokens[0] ?? "list").toLowerCase()
      if (action === "approve" || action === "reject") {
        const id = tokens[1]
        if (!id) return `Usage: /repairs ${action} <repair-id> [note]`
        const activity = getRepairActivity(id)
        if (!activity.record) return `Repair ${id} not found.`
        if (activity.record.status !== "AWAITING_INTEGRATION" && activity.record.status !== "VERIFIED") {
          return `Repair ${id} is ${activity.record.status}; only verified repairs awaiting integration can be ${action === "approve" ? "approved" : "rejected"}.`
        }
        const note = tokens.slice(2).join(" ")
        const ok = recordRepairApproval(id, action === "approve" ? "approved" : "rejected", note)
        if (!ok) return `Could not record the user decision for repair ${id}.`
        return action === "approve"
          ? `User approved integration of repair ${id}. Approval was recorded; no automatic merge or push was performed — integrate the branch manually after review.`
          : `User rejected integration of repair ${id}.`
      }
      const showId = action !== "list" ? action : tokens[0]
      if (showId && showId !== "list") {
        const activity = getRepairActivity(showId)
        if (!activity.record) return `Repair ${showId} not found.`
        const record = activity.record
        const verification = (record.verification ?? {}) as Record<string, unknown>
        return [
          `Repair ${record.id} — status=${record.status}`,
          `  failure: ${record.failureId}`,
          `  component: ${record.component ?? "unknown"}`,
          `  decision: ${record.coordinatorDecision ?? "none"}`,
          `  outcome: ${record.finalOutcome ?? "unknown"}`,
          `  verdict: ${String(verification.verdict ?? "unrecorded")}`,
          `  attempts: ${record.attempts}`,
          `  branch: ${record.repairBranch ?? "none"}`,
          `  commit: ${record.commitSha ?? "none"}`,
          `  worktree: ${record.worktreePath ?? "none"}`,
          `  autoMerged: false (user approval required; /repairs approve|reject ${record.id})`,
          ...(record.lastError ? [`  error: ${record.lastError}`] : []),
          ...(activity.events.length
            ? [
                "  Events:",
                ...activity.events.map(
                  (event) => `    - ${new Date(event.createdAt).toISOString()} ${event.kind}: ${event.detail}`,
                ),
              ]
            : []),
        ].join("\n")
      }
      const records = listRepairActivity({ limit: 20 })
      if (records.length === 0) return "No repair activity recorded."
      return [
        `Repairs (${records.length}):`,
        ...records.map((record) => {
          const verification = (record.verification ?? {}) as Record<string, unknown>
          return `  - ${record.id} [${record.status}] verdict=${String(verification.verdict ?? "-")} decision=${record.coordinatorDecision ?? "-"} branch=${record.repairBranch ?? "-"}`
        }),
        "",
        "Verified repairs stay unmerged and await user approval: /repairs approve|reject <id>",
      ].join("\n")
    },
  },
  {
    name: "help",
    title: "Show help",
    description: "Show all Argus commands with descriptions",
    slashes: ["help", "?"],
    needsTarget: false,
    handler: async () => {
      const all = getArgusTuiCommands()
      // Build a formatted help text grouped by category
      const lines = [
        "**Argus Commands**",
        "",
        // Assessment
        "**Assessment**",
        `  /assess <target>   ${all.find((c) => c.name === "assess")?.description ?? "Run assessment"}`,
        `  /blitz <target>    ${all.find((c) => c.name === "blitz")?.description ?? "Adaptive multi-agent assessment"}`,
        `  /recon <target>    ${all.find((c) => c.name === "recon")?.description ?? "Run reconnaissance"}`,
        `  /stop              ${all.find((c) => c.name === "stop")?.description ?? "Stop the running assessment"}`,
        "",
        // System
        "**System**",
        `  /doctor            ${all.find((c) => c.name === "doctor")?.description ?? "Health checks"}`,
        `  /status            ${all.find((c) => c.name === "status")?.description ?? "System status"}`,
        `  /encryption        ${all.find((c) => c.name === "encryption")?.description ?? "Manage encryption at rest"}`,
        `  /config            ${all.find((c) => c.name === "config")?.description ?? "Configuration"}`,
        "",
        // Data
        "**Data**",
        `  /findings          ${all.find((c) => c.name === "findings")?.description ?? "Browse findings"}`,
        `  /engagements       ${all.find((c) => c.name === "engagements")?.description ?? "List engagements"}`,
        `  /open <id>         ${all.find((c) => c.name === "open")?.description ?? "Open engagement or finding"}`,
        `  /report <id>       ${all.find((c) => c.name === "report")?.description ?? "Generate report"} (--format markdown|json|html|sarif)`,
        `  /resume <id>       ${all.find((c) => c.name === "resume")?.description ?? "Resume a paused engagement"}`,
        `  /recommend <id>    ${all.find((c) => c.name === "recommend")?.description ?? "Submit a work recommendation"}`,
        `  /reconcile <id>    ${all.find((c) => c.name === "reconcile")?.description ?? "Reconcile an uncertain task execution"}`,
        `  /history [id]      ${all.find((c) => c.name === "history")?.description ?? "Browse execution history"}`,
        `  /repairs [id]      ${all.find((c) => c.name === "repairs")?.description ?? "Show autonomous repairs"}`,
        "",
        // Tools
        "**Tools**",
        `  /tools             ${all.find((c) => c.name === "tools")?.description ?? "Show MCP tools"}`,
        `  /workflows         ${all.find((c) => c.name === "workflows")?.description ?? "Show workflows"}`,
        `  /spec              ${all.find((c) => c.name === "spec")?.description ?? "Show SPEC experiences"}`,
        `  /flows             ${all.find((c) => c.name === "flows")?.description ?? "Flow operations"}`,
        `  /verify <finding>  ${all.find((c) => c.name === "verify")?.description ?? "Browser verification"}`,
        `  /evidence          ${all.find((c) => c.name === "evidence")?.description ?? "Browse evidence"}`,
        "",
        "**Conversation**",
        "  Plain text goes to the conversational agent, which can call individual",
        "  tools (httpx, whatweb, nuclei, ...) but never the assessment pipeline.",
        "  Only the slash commands above start an assessment.",
        "",
        "**Navigation**",
        "  /help, /?  Show this help",
        "  /config    Show configuration",
        `  /workspace ${all.find((c) => c.name === "workspace")?.description ?? "Open assessment workspace"}`,
      ]
      return lines.join("\n")
    },
  },
  {
    name: "open",
    title: "Open engagement or finding detail",
    description: "Open an engagement by ID (ENG-xxx) or a finding by ID (FIND-xxx)",
    slashes: ["open"],
    needsTarget: true,
    handler: async (args: string) => {
      const id = args.trim().toLowerCase()
      if (!id) return "Usage: /open ENG-001 or /open FIND-001"
      const { EngagementStore } = await import("./engagement/store")
      const store = new EngagementStore()
      const eng = store.getEngagement(id)
      if (eng) {
        navigateTo({ type: "engagement", engagementId: id })
        return `Opened ${id}.`
      }
      if (id.startsWith("FIND-")) {
        const finding = store.getFinding(id)
        if (!finding) return `Finding ${id} not found.`
        navigateTo({ type: "finding", findingId: id })
        const analysis = store.getValidAnalysis(id)
        const sevLabels = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        const severityLabel = sevLabels[finding.severity] ?? "UNKNOWN"
        if (analysis) {
          const impact = analysis.impact.map((i) => `  • ${i}`).join("\n")
          const remediation = analysis.remediation.map((r) => `  • ${r}`).join("\n")
          return [
            `[${severityLabel}] ${finding.id} — ${finding.title}`,
            `Description: ${finding.description}`,
            ``,
            `AI Analysis:`,
            `${analysis.explanation}`,
            ``,
            `Impact:`,
            impact,
            ``,
            `Remediation:`,
            remediation,
            ``,
            `Generated by: ${analysis.model}`,
          ].join("\n")
        }
        return `[${severityLabel}] ${finding.id} — ${finding.title}\nDescription: ${finding.description}`
      }
      return `No engagement or finding found with ID: ${id}.`
    },
  },
  {
    name: "workspace",
    title: "Open assessment workspace",
    description: "Open the assessment workspace showing active engagements and progress",
    slashes: ["workspace"],
    needsTarget: false,
    handler: async () => {
      const { navigateTo } = await import("./tui/navigator")
      navigateTo({ type: "workspace" })
      return "Opened workspace view."
    },
  },
  {
    name: "verify",
    title: "Verify a finding",
    description: "Re-run browser verification for a specific finding",
    slashes: ["verify"],
    needsTarget: true,
    handler: async (args: string) => {
      const findingId = args.trim()
      if (!findingId) return "Usage: /verify <finding-id>"
      // verifyCommand already resolves the engagement and target URL internally.
      // No need to duplicate the lookup here — just pass the finding ID.
      // The default behavior uses the real store and credentials, which is correct for the TUI.
      const { verifyCommand } = await import("./commands/verify")
      return await verifyCommand(findingId)
    },
  },
  {
    name: "evidence",
    title: "Browse evidence",
    description: "Browse and manage captured evidence for findings",
    slashes: ["evidence"],
    needsTarget: false,
    handler: async (args: string) => {
      const { evidenceCommand } = await import("./commands/evidence")
      const tokens = args.trim().split(/\s+/).filter(Boolean)
      const action = (tokens[0] ?? "list") as "list" | "show" | "prune" | "verify-package"
      return await evidenceCommand(action, tokens.slice(1))
    },
  },
  {
    name: "encryption",
    title: "Manage encryption at rest",
    description: "Show encryption status, enable, or disable encryption at rest",
    slashes: ["encryption", "encrypt"],
    needsTarget: false,
    handler: async (args: string) => {
      const { EncryptionManager, EncryptionError } = await import("./storage/encryption")
      const tokens = args.trim().split(/\s+/).filter(Boolean)
      const action = tokens[0] ?? "status"

      switch (action) {
        case "status": {
          try {
            const { EngagementStore } = await import("./engagement/store")
            const key = await EncryptionManager.getMasterKey()
            if (!key) {
              return [
                "✗ Encryption is NOT initialized.",
                "",
                "  No master key found.",
                "  Run `argus encryption init` from the CLI to set up encryption.",
              ].join("\n")
            }
            const storeEnabled = EngagementStore.encryptionEnabled
            const keyCached = EncryptionManager.isCached()
            return [
              `✓ Encryption-at-rest: ${storeEnabled ? "ENABLED" : "DISABLED"}`,
              `  Key: ${key.subarray(0, 4).toString("hex")}... (256-bit AES-GCM)`,
              `  Cache: ${keyCached ? "loaded" : "expired (re-quired on next access)"}`,
              `  Storage: ${EncryptionManager.isFileBased() ? "File-based (~/.argus/.master-key.enc)" : "macOS Keychain"}`,
              "",
              `  To ${storeEnabled ? "disable" : "enable"}, type /encryption ${storeEnabled ? "off" : "on"}`,
            ].join("\n")
          } catch (err) {
            const msg = err instanceof EncryptionError ? err.message : String(err)
            return `✗ ${msg}`
          }
        }
        case "on": {
          try {
            const initialized = await EncryptionManager.isInitialized()
            if (!initialized) {
              return "✗ Cannot enable encryption: no master key found. Run `argus encryption init` from the CLI first."
            }
            await EncryptionManager.requireMasterKey()
            const { EngagementStore } = await import("./engagement/store")
            EngagementStore.encryptionEnabled = true
            return "✓ Encryption-at-rest is now ENABLED. New engagements will be encrypted."
          } catch (err) {
            const msg = err instanceof EncryptionError ? err.message : String(err)
            return `✗ ${msg}`
          }
        }
        case "off": {
          const { EngagementStore } = await import("./engagement/store")
          EngagementStore.encryptionEnabled = false
          return "✗ Encryption-at-rest is now DISABLED. Existing encrypted engagements remain encrypted."
        }
        default:
          return `Unknown action: "${action}". Usage: /encryption [status|on|off]`
      }
    },
  },
]

export function getArgusTuiCommands(): ArgusTuiCommand[] {
  return commands
}

export function findArgusTuiCommand(slashName: string): ArgusTuiCommand | undefined {
  return commands.find((c) => c.slashes.includes(slashName) || c.name === slashName)
}

/**
 * Structural subset of the MCP WorkersBridge used by the /tools handler.
 * Keeping this a local interface avoids a static import of bridge/mcp-client
 * (which pulls in child_process) at module load time.
 */
interface ToolsBridgeLike {
  connect(): Promise<void>
  getTools(): Promise<ToolDefinition[]>
  disconnect(): Promise<void>
}

/**
 * Test seam: injects a fake bridge so the /tools handler's worker fall-through
 * path can be exercised without spawning a real Python MCP worker (which needs
 * the full Python dependency tree — psycopg2 etc. — not available in the lint
 * unit job). Unlike mock.module, this never leaks into other test files.
 */
let _toolsBridgeFactory: ((workerPath: string) => ToolsBridgeLike) | undefined

export function setToolsBridgeFactory(
  factory: ((workerPath: string) => ToolsBridgeLike) | undefined,
): void {
  _toolsBridgeFactory = factory
}

/**
 * Module-level cache for /tools command — avoids spawning a fresh Python worker
 * on every invocation.
 *
 * Exported accessors allow tests to prime and inspect the cache without
 * actually spawning a worker process.
 */
let _cachedTools: ToolDefinition[] = []

/**
 * Reset the tools cache to empty. Useful for test teardown between runs.
 */
export function resetToolsCache(): void {
  _cachedTools = []
}

/**
 * Returns a snapshot of the current tools cache.
 */
export function getToolsCache(): readonly ToolDefinition[] {
  return [..._cachedTools]
}

/**
 * Prime the tools cache with data. Useful for tests to avoid spawning a real worker.
 */
export function setToolsCache(tools: ToolDefinition[]): void {
  _cachedTools = tools
}

function formatToolList(toolDefs: ToolDefinition[]): string {
  let output = `Registered MCP Tools (${toolDefs.length}):\n${"=".repeat(50)}\n`
  for (const t of toolDefs) {
    const caps = t.capabilities?.join(", ") ?? ""
    const quality = t.signal_quality ?? ""
    output += `\n  ${t.name}${caps ? ` — ${caps}` : ""}${quality ? ` [${quality}]` : ""}`
  }
  return output
}

/** Format a short help text for CLI usage */
export function formatCliHelp(): string {
  const all = getArgusTuiCommands()
  return [
    "Commands:",
    ...all
      .filter((c) => c.name !== "help")
      .map((c) => {
        const slashes = c.slashes.map((s) => `/${s}`).join(", ")
        return `  ${slashes.padEnd(25)} ${c.description}`
      }),
    "",
    "  Use /assess <target> to start an assessment (plain text is conversational).",
  ].join("\n")
}
