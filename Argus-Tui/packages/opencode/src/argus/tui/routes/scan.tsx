/**
 * Scan Dashboard — Real-time assessment progress and results.
 *
 * Shows live phase progress, finding severity breakdown, and
 * a detailed finding list. Uses reactive ScanStore signals for
 * instant updates instead of SQLite polling.
 *
 * On mount, pre-populates ScanStore from SQLite for persistence
 * recovery (e.g. reconnecting to a running engagement).
 */
import { createMemo, createSignal, onMount, For, Show, onCleanup } from "solid-js"
import { useKeyboard } from "@opentui/solid"
import { useTheme } from "@tui/context/theme"
import { Toast } from "@tui/ui/toast"
import { DropdownMenu } from "@tui/ui/dropdown-menu"
import { useRouteData } from "@tui/context/route"
import { useSDK } from "@tui/context/sdk"
import { ENGAGEMENT_METADATA_KEY } from "@/argus/engagement/session-binding"
import { getScanState, initScan, addPhase, completePhase, resetScan, setPlannerModel, appendLog } from "../scan-store"
import { responsiveBarWidth } from "../../shared/terminal"
import { ArgusKeybindingBar, useArgusBack } from "./keybinding-bar"

const SPINNER_CHARS = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

function phaseIcon(status: string): string {
  switch (status) {
    case "COMPLETED": case "PASS": return "✓"
    case "RUNNING": return "⟳"
    case "FAILED": return "✗"
    case "PENDING": return "○"
    default: return "○"
  }
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`
  const m = Math.floor(ms / 60000)
  const s = Math.floor((ms % 60000) / 1000)
  return `${m}m ${s}s`
}

export function ScanDashboard() {
  const route = useRouteData("scan")
  const sdk = useSDK()
  const { theme } = useTheme()
  const [loading, setLoading] = createSignal(true)
  const [error, setError] = createSignal<string | null>(null)
  const [retrying, setRetrying] = createSignal(false)

  // Reactive reads from ScanStore — updates instantly on mutation
  const scanState = getScanState()

  // Escape (or clicking "back") leaves this view without touching the run: the
  // footer binds it, and the failed-run actions reuse the same destination.
  const { goBack } = useArgusBack()

  /**
   * Re-run a failed assessment in the same engagement.
   *
   * The engagement id is reused on purpose: a fresh one would leave the failed
   * record behind and the screen would still be pointing at it. The runner
   * flips the existing engagement back to RUNNING and this view keeps
   * rendering the same scan state it already holds.
   */
  async function retry(): Promise<void> {
    if (retrying()) return
    setRetrying(true)
    try {
      const { runTuiAssessment } = await import("../assessment-run")
      // Bind the engagement to the session that already owns it, so a retry
      // never runs without a session identity.
      const listed = await sdk.client.session.list({ limit: 500 })
      if (listed.error) {
        throw new Error(`could not list sessions for the retry binding: ${JSON.stringify(listed.error)}`)
      }
      const owner = (listed.data ?? []).find((session) => {
        const metadata = session.metadata as Record<string, unknown> | undefined
        const binding = metadata?.[ENGAGEMENT_METADATA_KEY] as { engagementId?: string } | undefined
        return binding?.engagementId === route.engagementId
      })
      if (!owner) {
        throw new Error(`no session is bound to engagement ${route.engagementId}; refusing to retry unbound`)
      }
      await runTuiAssessment(
        { target: route.target, engagementId: route.engagementId, mode: "assess" },
        {
          navigate: false,
          onEngagement: async (engagement) => {
            const res = await sdk.client.session.update({
              sessionID: owner.id,
              metadata: {
                [ENGAGEMENT_METADATA_KEY]: {
                  engagementId: engagement.id,
                  target: engagement.target,
                  boundAt: Date.now(),
                  source: "assess",
                },
              },
            })
            if (res.error) {
              throw new Error(
                `could not bind engagement ${engagement.id} to session ${owner.id}: ${JSON.stringify(res.error)}`,
              )
            }
          },
        },
      )
    } catch (e) {
      appendLog(`Retry failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setRetrying(false)
    }
  }

  // `r` retries only a failed run, so a keypress cannot restart work in flight.
  useKeyboard((evt) => {
    if (evt.name !== "r" || retrying() || scanState.status !== "failed") return
    evt.preventDefault()
    evt.stopPropagation()
    void retry()
  })

  onMount(async () => {
    try {
      const { EngagementStore } = await import("@/argus/engagement/store")
      const store = new EngagementStore()
      const engagement = store.getEngagement(route.engagementId)
      if (!engagement) {
        setError("Engagement not found")
        setLoading(false)
        return
      }

      // Pre-populate ScanStore from SQLite for persistence recovery
      resetScan()
      initScan(engagement.target, engagement.id)

      const engPhases = store.getPhases(route.engagementId) as Array<{ id: string; name: string; status: string; error?: string }>
      const allFindings = store.getFindings(route.engagementId)
      const totalFindings = allFindings.length

      // Group findings by phase id for per-phase count display
      const findingsByPhase = new Map<string, number>()
      for (const f of allFindings) {
        const phaseKey = f.phase || "unknown"
        findingsByPhase.set(phaseKey, (findingsByPhase.get(phaseKey) ?? 0) + 1)
      }

      for (let i = 0; i < engPhases.length; i++) {
        const p = engPhases[i]
        addPhase({ id: p.id, name: p.name || p.id, index: i, total: engPhases.length })
        if (p.status === "COMPLETED" || p.status === "FAILED" || p.status === "PARTIAL") {
          const status = p.status === "PARTIAL" ? "partial" : p.status === "FAILED" ? "failed" : "completed"
          const phaseFindings = findingsByPhase.get(p.id) ?? 0
          completePhase(p.id, phaseFindings, p.error ? [p.error] : [], status)
        }
      }

      // Set scan status directly (total findings are accumulated per-phase via completePhase)
      // We intentionally do NOT call setTotalFindings(totalFindings) here because the per-phase
      // completePhase() calls above already add the per-phase counts to the total. Calling
      // setTotalFindings() on top would double-count findings from completed/partial phases on resume.
      const { completeScan } = await import("../scan-store")
      if (engagement.status === "COMPLETED" || engagement.status === "FAILED") {
        completeScan(engagement.status !== "FAILED")
      }

      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load")
      setLoading(false)
    }
  })

  onCleanup(() => {
    // Don't reset on cleanup — keeps last state visible
  })

  const statusColor = (s: string) =>
    s === "COMPLETED" || s === "PASS" ? theme.success : s === "RUNNING" ? theme.primary : s === "FAILED" ? theme.error : theme.textMuted

  // Derived memos from reactive ScanStore
  // A phase that ended partial or failed is finished too: counting only clean
  // completions left the bar at 0% for a whole run against a target where the
  // worker errors made every phase partial.
  const completedPhases = createMemo(() => scanState.phases.filter((p) => p.status !== "running").length)
  const totalPhases = createMemo(() => scanState.phases.length)
  const progressPct = createMemo(() => totalPhases() > 0 ? Math.round((completedPhases() / totalPhases()) * 100) : 0)

  // Animated spinner for running phases
  const [spinnerIdx, setSpinnerIdx] = createSignal(0)
  onMount(() => {
    const interval = setInterval(() => {
      setSpinnerIdx((prev) => (prev + 1) % SPINNER_CHARS.length)
    }, 120)
    onCleanup(() => clearInterval(interval))
  })
  const spinner = createMemo(() => SPINNER_CHARS[spinnerIdx()])

  // Available models for the model selector dropdown (lazy-loaded from LLMPlannerService)
  const [availableModels, setAvailableModels] = createSignal<string[]>([])
  const [modelsLoading, setModelsLoading] = createSignal(false)

  let modelsRefreshPromise: Promise<void> | null = null

  function refreshAvailableModels(): void {
    if (modelsLoading()) return
    setModelsLoading(true)
    modelsRefreshPromise = import("../../planner/llm-service")
      .then(async ({ LLMPlannerService }) => {
        // Models come from OpenCode's provider registry (async read).
        setAvailableModels(await LLMPlannerService.getAvailableModels())
      })
      .catch(() => {})
      .finally(() => {
        setModelsLoading(false)
        modelsRefreshPromise = null
      })
  }

  function selectModel(model: string): void {
    const refresh = modelsRefreshPromise ?? Promise.resolve()
    refresh.then(() => {
      import("../../planner/llm-service").then(({ LLMPlannerService }) => {
        LLMPlannerService.switchModel(model)
        setPlannerModel(
          `${model.includes("claude") ? "anthropic" : "openai"}/${model}`,
          `ARGUS_PLANNER_MODEL=${model}`,
        )
        appendLog(`🔁 Switched planner model to ${model}`)
      }).catch(() => {})
    })
  }

  // Progress bar characters
  const barWidth = createMemo(() => responsiveBarWidth())
  const filledBars = createMemo(() => Math.round((progressPct() / 100) * barWidth()))
  const emptyBars = createMemo(() => barWidth() - filledBars())
  const barFilled = createMemo(() => "█".repeat(filledBars()))
  const barEmpty = createMemo(() => "░".repeat(emptyBars()))

  // Running phase for highlighting
  const runningPhaseIndex = createMemo(() =>
    scanState.phases.findIndex((p) => p.status === "running")
  )

  return (
    <box flexDirection="column" paddingX={2} paddingTop={1} flexGrow={1}>
      {/* Header row: assessment title + model + status */}
      <box flexDirection="row" gap={1} paddingBottom={1}>
        <text fg={theme.text}><b>Assessment</b></text>
        <text fg={theme.textMuted}>{scanState.target || route.target}</text>
        {/* LLM model selector — dropdown with inline list of available models */}
        <Show when={scanState.llmPlanningModel && scanState.llmPlanningStatus === "completed"}>
          <DropdownMenu onOpenChange={(open: boolean) => { if (open) refreshAvailableModels() }}>
            <DropdownMenu.Trigger>
              <text fg={theme.textMuted}>{scanState.llmPlanningModel}</text>
            </DropdownMenu.Trigger>
            <DropdownMenu.Portal>
              <DropdownMenu.Content>
                <DropdownMenu.Group>
                  <DropdownMenu.GroupLabel>Planner Model (env: {scanState.llmPlanningModelConfig || scanState.llmPlanningModel})</DropdownMenu.GroupLabel>
                  <Show
                    when={!modelsLoading()}
                    fallback={<DropdownMenu.Item><DropdownMenu.ItemLabel>Loading...</DropdownMenu.ItemLabel></DropdownMenu.Item>}
                  >
                    <For each={availableModels()}>
                      {(model) => (
                        <DropdownMenu.RadioItem
                          value={model}
                          onSelect={() => selectModel(model)}
                        >
                          <DropdownMenu.ItemLabel>{model}</DropdownMenu.ItemLabel>
                        </DropdownMenu.RadioItem>
                      )}
                    </For>
                  </Show>
                </DropdownMenu.Group>
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu>
        </Show>
        <Show when={scanState.status === "running"}>
          <text fg={theme.primary}>{spinner()} Running</text>
        </Show>
        <Show when={scanState.status === "completed"}>
          <text fg={theme.success}>✓ Complete</text>
        </Show>
        <Show when={scanState.status === "failed"}>
          <text fg={theme.error}>✗ Failed</text>
        </Show>
        <Show when={scanState.status === "partial"}>
          <text fg={theme.warning}>⚠ Partial</text>
        </Show>
        <Show when={scanState.status === "stopped"}>
          <text fg={theme.textMuted}>■ Stopped</text>
        </Show>
      </box>

      <Show when={!loading() && !error()} fallback={
        <Show when={loading()}><text fg={theme.primary}>⠋ Loading...</text></Show>
      }>
        {/* Progress bar */}
        <box flexDirection="row" gap={1} paddingBottom={1}>
          <text fg={theme.primary}>{`${barFilled()}`}</text>
          <text fg={theme.textMuted}>{`${barEmpty()}`}</text>
          <text fg={theme.text}>{`${progressPct()}%`}</text>
          <text fg={theme.textMuted}>{`(${completedPhases()}/${totalPhases()} phases)`}</text>
          <Show when={scanState.durationMs > 0}>
            <text fg={theme.textMuted}>{`• ${formatDuration(scanState.durationMs)}`}</text>
          </Show>
        </box>

        {/* Finding severity summary box */}
        <box
          borderStyle="rounded"
          border
          borderColor={theme.textMuted}
          paddingX={1}
          paddingY={1}
          marginBottom={1}
        >
          {/* One line, one text node: the nested centred column measured to no
              width and the count never appeared. NOTE: <text> only accepts
              string children (TextNodeRenderable) — never interpolate raw
              numbers, undefined, or nested <text>/<b> inside it. */}
          <text fg={theme.text}>{`${scanState.totalFindings} findings`}</text>
        </box>

        {/* Verification progress indicator */}
        <Show when={scanState.verificationTotal > 0}>
          <box flexDirection="row" gap={1} paddingBottom={1}>
            <Show
              when={scanState.verificationStatus === "completed"}
              fallback={
                <box flexDirection="row" gap={1}>
                  <text fg={theme.primary}>{`${spinner()}`}</text>
                  <text fg={theme.text}>{`Verifying findings: ${scanState.verificationCurrent}/${scanState.verificationTotal}`}</text>
                </box>
              }
            >
              <box flexDirection="row" gap={1}>
                <Show when={scanState.verificationFailed === 0}>
                  <text fg={theme.success}>✓</text>
                </Show>
                <Show when={scanState.verificationFailed > 0}>
                  <text fg={theme.warning}>⚠</text>
                </Show>
                <text fg={theme.text}>{`Verification complete: ${scanState.verificationPassed} passed${scanState.verificationFailed > 0 ? `, ${scanState.verificationFailed} failed` : ""}`}</text>
              </box>
            </Show>
          </box>
        </Show>

        {/* AI Analysis progress indicator */}
        <Show when={scanState.analysisTotal > 0}>
          <box flexDirection="row" gap={1} paddingBottom={1}>
            <Show
              when={scanState.analysisCurrent < scanState.analysisTotal}
              fallback={
                <text fg={theme.success}>{`✓ AI analysis complete (${scanState.analysisTotal} findings)`}</text>
              }
            >
              <text fg={theme.primary}>{`${spinner()} Analyzing findings: ${scanState.analysisCurrent}/${scanState.analysisTotal}`}</text>
            </Show>
          </box>
        </Show>

        {/* ── LLM Planning Analysis ── */}
        <Show when={scanState.llmPlanningStatus !== "idle"}>
          <box
            borderStyle="rounded"
            border
            borderColor={scanState.llmPlanningStatus === "running" ? theme.primary : scanState.llmPlanningStatus === "failed" ? theme.error : theme.success}
            paddingX={1}
            paddingY={1}
            marginBottom={1}
          >
            <scrollbox maxHeight={10} stickyScroll stickyStart="bottom" viewportCulling>
            <box flexDirection="column" gap={1}>
              <box flexDirection="row" gap={1}>
                <Show when={scanState.llmPlanningStatus === "running"}>
                  <text fg={theme.primary}>{`${spinner()} LLM Analysis`}</text>
                </Show>
                <Show when={scanState.llmPlanningStatus === "completed"}>
                  <text fg={theme.success}>✓ LLM Analysis</text>
                </Show>
                <Show when={scanState.llmPlanningStatus === "failed"}>
                  <text fg={theme.error}>✗ LLM Analysis failed</text>
                </Show>
                <Show when={scanState.llmPlanningSuggestions.length > 0}>
                  <text fg={theme.textMuted}>{`(${scanState.llmPlanningSuggestions.length} suggestions)`}</text>
                </Show>
              </box>
              <Show when={scanState.llmPlanningTargetAnalysis && scanState.llmPlanningTargetAnalysis.length > 0}>
                <text fg={theme.textMuted} wrapMode="word">{`${scanState.llmPlanningTargetAnalysis ?? ""}`}</text>
              </Show>
              <Show when={scanState.llmPlanningError}>
                <text fg={theme.error} wrapMode="word">{`${scanState.llmPlanningError ?? ""}`}</text>
              </Show>
              <Show when={scanState.llmPlanningSuggestions.length > 0}>
                <For each={scanState.llmPlanningSuggestions}>
                  {(suggestion) => (
                    <box flexDirection="column" gap={0} paddingLeft={1}>
                      <text fg={theme.text} wrapMode="word">{`→ ${(suggestion.capabilities ?? []).join(", ")}`}</text>
                      <Show when={suggestion.reasoning && suggestion.reasoning.length > 0}>
                        <text fg={theme.textMuted} wrapMode="word">{`  ${clip(suggestion.reasoning ?? "", 280)}`}</text>
                      </Show>
                    </box>
                  )}
                </For>
              </Show>
            </box>
            </scrollbox>
          </box>
        </Show>

        {/* ── LLM Replan Analysis ── */}
        <Show when={scanState.llmReplanEntries.length > 0}>
          <box
            borderStyle="rounded"
            border
            borderColor={theme.warning}
            paddingX={1}
            paddingY={1}
            marginBottom={1}
          >
            <scrollbox maxHeight={10} stickyScroll stickyStart="bottom" viewportCulling>
            <box flexDirection="column" gap={1}>
              <box flexDirection="row" gap={1}>
                <text fg={theme.warning}>{"⟳ LLM Replan"}</text>
                <text fg={theme.textMuted}>{`(${scanState.llmReplanEntries.length} analysis)`}</text>
              </box>
              <For each={scanState.llmReplanEntries}>
                {(entry, idx) => (
                  <box flexDirection="column" gap={0} paddingLeft={1}>
                    <Show when={entry.stopAssessment}>
                      <text fg={theme.success} wrapMode="word">{`■ Stop recommended`}</text>
                      <text fg={theme.textMuted} wrapMode="word">{`  ${clip(entry.reasoning, 280)}`}</text>
                    </Show>
                    <Show when={!entry.stopAssessment && (entry.suggestedCapabilities ?? []).length > 0}>
                      <text fg={theme.primary} wrapMode="word">{`→ ${(entry.suggestedCapabilities ?? []).join(", ")}`}</text>
                      <text fg={theme.textMuted} wrapMode="word">{`  ${clip(entry.reasoning, 280)}`}</text>
                    </Show>
                  </box>
                )}
              </For>
            </box>
            </scrollbox>
          </box>
        </Show>

        {/* Phase list with enhanced visualization */}
        <Show when={scanState.phases.length > 0}>
          <text fg={theme.textMuted} paddingBottom={1}>Workflow Phases</text>
        </Show>
        {/* Bounded and scrollable: a phase with a long error drew past the panel
            and over the transcript, and a replanned run with a dozen phases
            pushed the activity log off the screen. */}
        <Show when={scanState.phases.length > 0}>
        <scrollbox maxHeight={8} stickyScroll stickyStart="bottom" viewportCulling>
        <For each={scanState.phases}>
          {(phase, idx) => {
            // Everything reactive is read inside the rendered expression: the
            // old row hoisted `const isRunning = …` outside the JSX, so the
            // text effect captured isRunning=true for the phase that was
            // running at mount time and, because the ternary short-circuited,
            // never read phase.status. That row stayed frozen at "running" for
            // the rest of the run even after the phase completed.
            return (
              <box
                flexDirection="column"
                paddingLeft={1}
                border={["left"]}
                borderColor={idx() === runningPhaseIndex() ? theme.primary : statusColor(phase.status.toUpperCase())}
              >
                <text fg={theme.text}>{`${pad(phaseLine(phase, idx() === runningPhaseIndex(), spinner()))}`}</text>
                <Show when={(phase.errors ?? []).length > 0}>
                  <box flexDirection="row" gap={1} paddingLeft={3}>
                    <text fg={theme.error}>{`${pad(`⚠ ${clip((phase.errors ?? []).join("; "), 130)}`)}`}</text>
                  </box>
                </Show>
              </box>
            )
          }}
        </For>
        </scrollbox>
        </Show>

        {/* Bottom region: the transcript takes the leftover height, so a taller
            terminal shows more lines without a row-count guess and a resize is
            handled by the layout. minHeight keeps six rows for it even when the
            panels above need more than the screen has, so the transcript cannot
            collapse to nothing on a short terminal. */}
        <box flexDirection="column" flexGrow={1}>
          <Show when={scanState.log.length > 0}>
            <text fg={theme.textMuted} paddingTop={1}>Activity Log</text>
            <scrollbox flexGrow={1} minHeight={6} stickyScroll stickyStart="bottom" viewportCulling>
              <For each={scanState.log}>
                {(entry) => (
                  <text fg={theme.textMuted}>{`${entry ?? ""}`}</text>
                )}
              </For>
            </scrollbox>
          </Show>
          {/* Until the first entry arrives the transcript is absent, so a spacer
              keeps the bottom of the layout anchored instead of letting the
              panels float up. It is hidden once the scrollbox exists, or the two
              would split the leftover height. */}
          <Show when={scanState.log.length === 0}>
            <box flexGrow={1} />
          </Show>
        </box>
      </Show>

      {/* A failed run used to be a dead end that only reported the error. Give
          the operator the two things they can actually do about it. */}
      <Show when={scanState.status === "failed"}>
        <box flexDirection="row" gap={1} paddingTop={1}>
          <text fg={theme.error}>✗</text>
          <text fg={theme.text}>Run failed —</text>
          <box onMouseUp={() => void retry()}>
            <text fg={retrying() ? theme.textMuted : theme.primary}>
              {retrying() ? "⟳ retrying…" : "[retry]"}
            </text>
          </box>
          <box onMouseUp={goBack}>
            <text fg={theme.textMuted}>[back]</text>
          </box>
        </box>
      </Show>

      {/* Shared footer — this view has no prompt input, so say how to leave. */}
      <ArgusKeybindingBar
        hints={scanState.status === "failed" ? [{ keys: "r", label: retrying() ? "retrying…" : "retry" }] : []}
      />

      <Toast />

      {/* Error state */}
      <Show when={error() !== null}>
        <box flexDirection="row" gap={1}>
          <text fg={theme.error}>{"✗"}</text>
          <text fg={theme.text}>{`${error() ?? ""}`}</text>
        </box>
      </Show>

    </box>
  )
}
/** One line describing a phase, rebuilt whenever its status or count changes. */
function phaseLine(phase: { name: string; status: string; findings: number }, isRunning: boolean, spinner: string): string {
  const icon = isRunning ? spinner : phaseIcon(phase.status.toUpperCase())
  const status = isRunning ? "running" : phase.status
  const findings = phase.status === "completed" && phase.findings > 0 ? `  ${phase.findings} finding(s)` : ""
  return `${icon} ${phase.name} ${status}${findings}`
}
/**
 * Pad a line out to a fixed width so a shrinking label cannot leave the tail of
 * the previous one behind on screen.
 */
function pad(line: string): string {
  return line.padEnd(120)
}

/** Keep a phase's inline detail from drawing across the rest of the screen. */
function clip(text: string | undefined | null, max: number): string {
  const s = text ?? ""
  return s.length > max ? s.slice(0, max - 1) + "…" : s
}

export default ScanDashboard
