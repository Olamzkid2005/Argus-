/**
 * Findings Viewer — Browse, filter, and inspect assessment findings.
 *
 * Shows findings with severity badges, confidence levels, evidence
 * counts, and tool attribution. Supports filtering by severity.
 */
import { createMemo, createSignal, onMount, For, Show } from "solid-js"
import { useTheme } from "@tui/context/theme"
import { useRouteData } from "@tui/context/route"
import { navigateTo } from "@/argus/tui/navigator"
import { Toast, useToast } from "@tui/ui/toast"
import { ArgusKeybindingBar } from "./keybinding-bar"

interface FindingRow {
  id: string
  title: string
  severity: number
  confidence: number
  description: string
  tool: string
  phase: string
  status: string
  cwe?: string
  owasp?: string
  remediation?: string
  createdAt: string
  evidenceCount?: number
}

const SEV_LABELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
const CONF_LABELS = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "VERIFIED", "CONFIRMED"]

const CONF_COLORS = ["#888", "#888", "#e8a838", "#5898e8", "#48b848", "#48b848"]

function confColor(confidence: number): string {
  const idx = Math.min(Math.max(confidence, 0), 5)
  return CONF_COLORS[idx]
}

function statusIcon(status: string): string {
  switch (status.toUpperCase()) {
    case "CONFIRMED": return "✓"
    case "REJECTED": return "✗"
    case "DISMISSED": return "⊘"
    case "FINALIZED": return "🔒"
    case "PENDING": return "○"
    default: return "○"
  }
}

function statusColor(status: string, theme: ReturnType<typeof useTheme>["theme"]) {
  switch (status.toUpperCase()) {
    case "CONFIRMED": return theme.success
    case "REJECTED": return theme.error
    case "DISMISSED": return theme.warning
    case "FINALIZED": return theme.info
    default: return theme.textMuted
  }
}

export function FindingCard(props: { finding: FindingRow; theme: ReturnType<typeof useTheme>["theme"] }) {
  const { finding, theme } = props
  const sevLabel = SEV_LABELS[finding.severity] ?? "UNKNOWN"
  const sevColor = finding.severity >= 4 ? theme.error : finding.severity >= 3 ? theme.warning : finding.severity >= 2 ? theme.info : theme.textMuted

  // Colored confidence dots with gradient
  const confLevel = Math.min(finding.confidence, 5)
  const confLabel = CONF_LABELS[confLevel] ?? "UNKNOWN"

  return (
    <box
      flexDirection="column"
      paddingX={1}
      paddingY={1}
      border={["round"]}
      borderColor={sevColor}
      {...({ onClick: () => navigateTo({ type: "finding", findingId: finding.id }) } as any)}
    >
      {/* Header: severity badge + title + status */}
      <box flexDirection="row" gap={1}>
        <text fg={sevColor}><b>[{sevLabel}]</b></text>
        <text fg={theme.text}><b>{finding.title}</b></text>
        <Show when={finding.status !== "PENDING"}>
          <text fg={statusColor(finding.status, theme)}>{statusIcon(finding.status)} {finding.status.toLowerCase()}</text>
        </Show>
      </box>
      <text fg={theme.textMuted}>ID: {finding.id}</text>

      {/* Confidence with colored dots */}
      <box flexDirection="row" gap={1} paddingTop={1}>
        <text fg={theme.textMuted}>Confidence: </text>
        <For each={Array.from({ length: 5 }, (_, i) => i)}>
          {(i) => (
            <text fg={i < confLevel ? confColor(finding.confidence) : theme.textMuted}>
              {i < confLevel ? "●" : "○"}
            </text>
          )}
        </For>
        <text fg={confColor(finding.confidence)}>{confLabel}</text>
      </box>

      {/* Meta row: tool + phase + evidence count */}
      <box flexDirection="row" gap={1}>
        <text fg={theme.textMuted}>Tool: {finding.tool}</text>
        <Show when={finding.phase}>
          <text fg={theme.textMuted}>Phase: {finding.phase}</text>
        </Show>
        <Show when={finding.evidenceCount !== undefined && finding.evidenceCount > 0}>
          <text fg={theme.textMuted}>Evidence: {finding.evidenceCount} artifacts</text>
        </Show>
      </box>

      {/* CWE/OWASP */}
      <Show when={finding.cwe}>
        <box flexDirection="row" gap={1}>
          <text fg={theme.textMuted}>CWE: {finding.cwe}</text>
          <Show when={finding.owasp}>
            <text fg={theme.textMuted}>OWASP: {finding.owasp}</text>
          </Show>
        </box>
      </Show>

      {/* Description preview */}
      <Show when={finding.description}>
        <text fg={theme.text} paddingTop={1}>
          {finding.description.length > 200 ? finding.description.slice(0, finding.description.slice(0, 200).lastIndexOf(" ")) + "..." : finding.description}
        </text>
      </Show>

      <text fg={theme.primary}>Enter to view details</text>
    </box>
  )
}

export function FindingsViewer() {
  const route = useRouteData("findings")
  const { theme } = useTheme()

  const [allFindings, setAllFindings] = createSignal<FindingRow[]>([])
  const [filterSev, setFilterSev] = createSignal<number | null>(null)
  const [loading, setLoading] = createSignal(true)
  const [loadError, setLoadError] = createSignal<string | null>(null)
  const toast = useToast()

  onMount(async () => {
    try {
      const { EngagementStore } = await import("@/argus/engagement/store")
      const store = new EngagementStore()
      const all = store.listEngagements() as Array<{ id: string; target: string }>
      const engId = route.engagementId ?? (all.length > 0 ? all[0].id : null)
      if (!engId) {
        setLoadError("No engagement found — run an assessment first.")
        setLoading(false)
        return
      }
      const [findings, evidenceCounts] = await Promise.all([
        Promise.resolve(store.getFindings(engId)),
        Promise.resolve(store.getEvidenceCountsByEngagement(engId)),
      ])
      const rows: FindingRow[] = []
      for (const f of findings) {
        rows.push({
          id: f.id ?? "",
          title: f.title,
          severity: f.severity ?? 0,
          confidence: f.confidence ?? 0,
          description: (f.description ?? "").slice(0, 500),
          tool: f.tool ?? "",
          phase: f.phase ?? "",
          status: f.status ?? "PENDING",
          cwe: f.cwe,
          owasp: f.owasp,
          remediation: f.remediation,
          createdAt: f.created_at ?? "",
          evidenceCount: evidenceCounts[f.id] ?? 0,
        })
      }
      setAllFindings(rows)
      setLoading(false)
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Unknown error"
      console.error("Failed to load findings:", e)
      setLoadError(msg)
      toast.error(msg)
      setLoading(false)
    }
  })

  const filtered = createMemo(() => {
    const items = allFindings()
    return filterSev() !== null ? items.filter((f) => f.severity === filterSev()) : items
  })

  const counts = createMemo(() => ({
    critical: allFindings().filter((f) => f.severity >= 4).length,
    high: allFindings().filter((f) => f.severity === 3).length,
    medium: allFindings().filter((f) => f.severity === 2).length,
    low: allFindings().filter((f) => f.severity === 1).length,
    info: allFindings().filter((f) => f.severity === 0).length,
  }))

  // Pagination
  const [page, setPage] = createSignal(1)
  const pageSize = 10
  const totalPages = createMemo(() => Math.max(1, Math.ceil(filtered().length / pageSize)))
  const pagedFindings = createMemo(() => {
    const items = filtered()
    const p = page()
    return items.slice((p - 1) * pageSize, p * pageSize)
  })



  return (
    <box flexDirection="column" paddingX={2} paddingTop={1} flexGrow={1}>
      <text fg={theme.text}>Findings</text>

      {/* Severity filter chips */}
      <box flexDirection="row" gap={1} paddingTop={1} flexWrap="wrap">
        <box {...({ onClick: () => { setFilterSev(null); setPage(1) } } as any)}>
          <text fg={filterSev() === null ? theme.primary : theme.textMuted}>
            All ({allFindings().length})
          </text>
        </box>
        <box {...({ onClick: () => { setFilterSev(4); setPage(1) } } as any)}>
          <text fg={filterSev() === 4 ? theme.error : theme.textMuted}>
            Critical ({counts().critical})
          </text>
        </box>
        <box {...({ onClick: () => { setFilterSev(3); setPage(1) } } as any)}>
          <text fg={filterSev() === 3 ? theme.warning : theme.textMuted}>
            High ({counts().high})
          </text>
        </box>
        <box {...({ onClick: () => { setFilterSev(2); setPage(1) } } as any)}>
          <text fg={filterSev() === 2 ? theme.info : theme.textMuted}>
            Medium ({counts().medium})
          </text>
        </box>
        <box {...({ onClick: () => { setFilterSev(0); setPage(1) } } as any)}>
          <text fg={filterSev() === 0 ? theme.info : theme.textMuted}>
            Info ({counts().info})
          </text>
        </box>
        <box {...({ onClick: () => { setFilterSev(1); setPage(1) } } as any)}>
          <text fg={filterSev() === 1 ? theme.text : theme.textMuted}>
            Low ({counts().low})
          </text>
        </box>
      </box>

      {/* Error state */}
      <Show when={loadError() !== null}>
        <box flexDirection="row" gap={1} paddingTop={2}>
          <text fg={theme.error}>✗</text>
          <text fg={theme.text}>{loadError()}</text>
        </box>
      </Show>

      <Show when={!loading() && loadError() === null} fallback={
        <Show when={loading()}>
          <text fg={theme.primary}>⠋ Loading...</text>
        </Show>
      }>
        <Show when={pagedFindings().length > 0} fallback={
          <box>
            <Show when={filterSev() === null}>
              <text fg={theme.textMuted} paddingTop={2}>No findings for this engagement.</text>
            </Show>
            <Show when={filterSev() !== null}>
              <text fg={theme.textMuted} paddingTop={2}>No findings match the current filter.</text>
            </Show>
          </box>
        }>
          <For each={pagedFindings()}>
            {(finding) => <FindingCard finding={finding} theme={theme} />}
          </For>
          {/* Pagination */}
          <Show when={totalPages() > 1}>
            <box flexDirection="row" gap={1} paddingTop={1} justifyContent="center">
              <Show when={page() > 1}>
                <box {...({ onClick: () => setPage((p) => Math.max(1, p - 1)) } as any)}><text fg={theme.primary}>◀ Prev</text></box>
              </Show>
              <text fg={theme.textMuted}>Page {page()}/{totalPages()}</text>
              <Show when={page() < totalPages()}>
                <box {...({ onClick: () => setPage((p) => Math.min(totalPages(), p + 1)) } as any)}><text fg={theme.primary}>Next ▶</text></box>
              </Show>
            </box>
          </Show>
        </Show>
      </Show>

      <ArgusKeybindingBar />
      <Toast />
    </box>
  )
}
export default FindingsViewer
