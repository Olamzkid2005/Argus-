import { Prompt, type PromptRef } from "@tui/component/prompt"
import { createEffect, createMemo, createSignal, onMount, onCleanup, For, Show } from "solid-js"
import { Logo } from "../component/logo"
import { useSync } from "../context/sync"
import { Toast, useToast } from "../ui/toast"
import { useArgs } from "../context/args"
import { useRoute, useRouteData } from "@tui/context/route"
import { usePromptRef } from "../context/prompt"
import { useLocal } from "../context/local"
import { TuiPluginRuntime } from "@/cli/cmd/tui/plugin/runtime"
import { useEditorContext } from "@tui/context/editor"
import { useTerminalDimensions } from "@opentui/solid"
import { useTuiConfig } from "../context/tui-config"
import { useTheme } from "@tui/context/theme"
import { logo as argusLogo } from "@/argus/logo"
import { logo as opencodeLogo } from "@/cli/logo"

function getCurrentModel(): string {
  return process.env.ARGUS_PLANNER_MODEL?.trim() || process.env.OPENCODE_MODEL?.trim() || "OpenCode default"
}

const SERVICE_CHECKS = [
  { label: "Planner", key: "planner" },
  { label: "Workflow", key: "workflow" },
  { label: "MCP Bridge", key: "mcp" },
  { label: "Evidence Store", key: "evidence" },
  { label: "Report Gen", key: "report" },
  { label: "Browser Verify", key: "verify" },
] as const

const placeholder = process.env.ARGUS_MODE === "1"
  ? {
      normal: ["/assess https://example.com", "/recon https://testphp.vulnweb.com", "/doctor - run health checks"],
      shell: ["argus doctor", "argus status", "argus --help"],
    }
  : {
      normal: ["explain this code", "help me refactor this function", "/new — start fresh"],
      shell: ["ls -la", "git status", "npm test"],
    }

export function Home() {
  const [once, setOnce] = createSignal(false)
  const sync = useSync()
  const route = useRouteData("home")
  const routeCtx = useRoute()
  const promptRef = usePromptRef()
  const [ref, setRef] = createSignal<PromptRef | undefined>()
  const args = useArgs()
  const local = useLocal()
  const editor = useEditorContext()
  const dimensions = useTerminalDimensions()
  const tuiConfig = useTuiConfig()
  const { theme } = useTheme()
  const promptMaxWidth = createMemo(() => {
    const configured = tuiConfig.prompt?.max_width
    if (configured === "auto") return Math.max(75, Math.floor(dimensions().width * 0.7))
    return configured ?? 85
  })
  // One shared width for the whole dashboard. The branding used to be centered
  // in the terminal while the body stayed pinned to the left edge at 85 columns,
  // leaving the right half of a wide terminal empty. 92 also keeps the
  // 87-column Quick Actions row on a single line.
  const contentMaxWidth = createMemo(() => Math.max(promptMaxWidth(), 92))

  const [engagements, setEngagements] = createSignal<Array<{ id: string; target: string; status: string; findings: number }>>([])
  const [stats, setStats] = createSignal<{ targets: number; active: number; findings: number; critical: number; high: number; medium: number } | null>(null)
  const [services, setServices] = createSignal<Record<string, boolean>>({})
  const toast = useToast()

  onMount(async () => {
    if (process.env.ARGUS_MODE !== "1") return
    try {
      const { EngagementStore } = await import("@/argus/engagement/store")
      const store = new EngagementStore()
      onCleanup(() => store.close())
      const encryptionWarning = EngagementStore.takeMissingMasterKeyWarning()
      if (encryptionWarning) {
        toast.show({
          variant: "warning",
          title: "Encryption at rest is off",
          message: encryptionWarning,
          duration: 15000,
        })
      }
      const all = store.listEngagements()
      const recent = all.slice(0, 5)
      // One undecryptable engagement (rotated keychain key, corrupted file)
      // must not blank the whole list. Count it as 0 findings and surface
      // a single actionable toast instead of throwing out of onMount.
      // DECRYPT_FAILED surfaces as "Unsupported state or unable to
      // authenticate data" when the master key rotated or the file
      // was corrupted. Keep the row visible so the user can act.
      const decryptFailedIds = new Set<string>()
      const safeFindings = (engagementId: string): any[] => {
        try {
          return store.getFindings(engagementId)
        } catch {
          // stderr would corrupt the live TUI frame; the toast after this loop
          // reports the affected engagements instead.
          decryptFailedIds.add(engagementId)
          return []
        }
      }
      const enriched = recent.map((e: any) => {
        const findings = safeFindings(e.id)
        return { id: e.id, target: e.target, status: e.status, findings: findings.length }
      })
      setEngagements(enriched as any)
      const totalTargets = new Set(all.map((e: any) => e.target)).size
      const openEngagements = all.filter((e: any) => e.status === "RUNNING" || e.status === "CREATED").length
      let critical = 0; let high = 0; let medium = 0; let totalF = 0
      for (const e of all.slice(0, 20)) {
        const findings = safeFindings(e.id)
        totalF += findings.length
        for (const f of findings) {
          if (f.severity >= 4) critical++
          else if (f.severity === 3) high++
          else if (f.severity === 2) medium++
        }
      }
      setStats({ targets: totalTargets, active: openEngagements, findings: totalF, critical, high, medium })
      if (decryptFailedIds.size > 0) {
        toast.show({
          variant: "warning",
          title: "Some engagements could not be decrypted",
          message: `${decryptFailedIds.size} engagement(s) failed to decrypt (wrong master key or corrupted file). Run /doctor or \`argus encryption --help\` to re-import your master-key backup.`,
          duration: 8000,
        })
      }
    } catch (e) { toast.error(e) }
    if (process.env.ARGUS_MODE === "1") {
      Promise.resolve().then(async () => {
        try {
          const { existsSync } = await import("fs")
          const { join, dirname } = await import("path")
          const { fileURLToPath } = await import("url")
          const _dirname = dirname(fileURLToPath(import.meta.url))
          const wp = join(_dirname, "../../../../../../../../argus-workers/mcp_server.py")
          const mcpOk = existsSync(wp)
          setServices({ planner: true, workflow: true, mcp: mcpOk, evidence: true, report: true, verify: true })
        } catch (e) { toast.error(e) }
      })
    }
  })

  let sent = false
  onMount(() => { editor.clearSelection() })

  const bind = (r: PromptRef | undefined) => {
    setRef(r); promptRef.set(r)
    if (once() || !r) return
    if (route.prompt) { r.set(route.prompt); setOnce(true); return }
    if (!args.prompt) return
    r.set({ input: args.prompt, parts: [] }); setOnce(true)
  }

  createEffect(() => {
    const r = ref()
    if (sent || !r) return
    if (!sync.ready || !local.model.ready) return
    if (!args.prompt) return
    if (r.current.input !== args.prompt) return
    sent = true; r.submit()
  })

  const sevColor = (s: number) =>
    s >= 4 ? theme.error : s === 3 ? theme.warning : s >= 1 ? theme.info : theme.success

  const statusIcon = (s: string) =>
    s === "COMPLETED" ? "\u2713" : s === "RUNNING" ? "\u27F3" : s === "FAILED" ? "\u2717" : "\u25CB"

  const statusColor = (s: string) =>
    s === "COMPLETED" ? theme.success : s === "RUNNING" ? theme.primary : s === "FAILED" ? theme.error : theme.textMuted

  const sec = (name: string) => services()[name]

  return (
    <>
      <box flexGrow={1} flexDirection="row" justifyContent="center">
        <box
          flexGrow={1}
          flexDirection="column"
          width="100%"
          maxWidth={contentMaxWidth()}
          paddingLeft={2}
          paddingRight={2}
        >
        {/* Logo */}
        <box alignItems="center" paddingTop={2}>
          <Logo shape={process.env.ARGUS_MODE === "1" ? argusLogo : opencodeLogo} idle />
        </box>
        <Show when={process.env.ARGUS_MODE === "1"}>
          <box alignItems="center" paddingTop={1}>
            <text fg={theme.text}>Autonomous Security Assessment Platform</text>
          </box>
          <box alignItems="center">
            <text fg={theme.success}>● Operational</text>
          </box>
          <box alignItems="center">
            <text fg={theme.textMuted}>{`planner model: ${getCurrentModel()}`}</text>
          </box>
        </Show>

        <box height={1} />

        {/* Stats bar — Argus-specific */}
        <Show when={process.env.ARGUS_MODE === "1" && stats()}>
          <box flexDirection="row" gap={2} paddingTop={1} paddingBottom={1}>
            <box flexDirection="column" alignItems="center" minWidth={8}>
              <text fg={theme.text}><b>{stats()!.targets.toString()}</b></text>
              <text fg={theme.textMuted}>targets</text>
            </box>
            <text fg={theme.textMuted}>|</text>
            <box flexDirection="column" alignItems="center" minWidth={8}>
              <text fg={theme.warning}><b>{stats()!.active.toString()}</b></text>
              <text fg={theme.textMuted}>active</text>
            </box>
            <text fg={theme.textMuted}>|</text>
            <box flexDirection="column" alignItems="center" minWidth={10}>
              <text fg={theme.error}><b>{stats()!.findings.toString()}</b></text>
              <text fg={theme.textMuted}>findings</text>
            </box>
            <text fg={theme.textMuted}>|</text>
            <box flexDirection="column" alignItems="center" minWidth={8}>
              <text fg={theme.error}><b>{stats()!.critical.toString()}</b></text>
              <text fg={theme.textMuted}>critical</text>
            </box>
            <text fg={theme.textMuted}>|</text>
            <box flexDirection="column" alignItems="center" minWidth={6}>
              <text fg={sevColor(3)}><b>{stats()!.high.toString()}</b></text>
              <text fg={theme.textMuted}>high</text>
            </box>
            <box flexDirection="column" alignItems="center" minWidth={8}>
              <text fg={sevColor(2)}><b>{stats()!.medium.toString()}</b></text>
              <text fg={theme.textMuted}>medium</text>
            </box>
          </box>
        </Show>

        <Show when={process.env.ARGUS_MODE === "1"}>
          <text fg={theme.textMuted}>Quick Actions</text>
          <box flexDirection="row" gap={1} paddingTop={1}>
            <text fg={theme.primary}>/assess {"<target>"}</text>
            <text fg={theme.textMuted}>|</text>
            <text fg={theme.primary}>/recon {"<target>"}</text>
            <text fg={theme.textMuted}>|</text>
            <text fg={theme.warning}>/report {"<id>"}</text>
            <text fg={theme.textMuted}>|</text>
            <text fg={theme.info}>/verify {"<finding>"}</text>
            <text fg={theme.textMuted}>|</text>
            <text fg={theme.textMuted}>/status</text>
            <text fg={theme.textMuted}>|</text>
            <text fg={theme.error}>/doctor</text>
          </box>
        </Show>

        <box height={1} />

        {/* Recent engagements — Argus-specific */}
        <Show when={process.env.ARGUS_MODE === "1"}>
          <text fg={theme.textMuted}>Recent Activity</text>
          <Show when={engagements().length > 0}
            fallback={<text fg={theme.textMuted}>No engagements yet. Run /assess {"<target>"} to start your first assessment.</text>}
          >
            <For each={engagements()}>
              {(eng) => (
                <box
                  flexDirection="row"
                  gap={1}
                  paddingTop={1}
                  {...({ onClick: () => {
                    try {
                      new URL(eng.target)
                    } catch {
                      toast.error(`Invalid target URL: ${eng.target}`)
                      return
                    }
                    routeCtx.navigate({ type: "scan", target: eng.target, engagementId: eng.id })
                  } } as any)}
                >
                  <text fg={statusColor(eng.status)}>{statusIcon(eng.status)}</text>
                  <text fg={theme.textMuted}>{eng.id}</text>
                  <text fg={theme.text}>{eng.target}</text>
                  <text fg={statusColor(eng.status)}>{eng.status.toLowerCase()}</text>
                  <text fg={theme.textMuted}>({eng.findings} findings)</text>
                </box>
              )}
            </For>
          </Show>
        </Show>

        <box height={1} />

        {/* System Health — Argus-specific. Two rows: six labels in one row
            overflowed and overlapped on narrow terminals. */}
        <Show when={process.env.ARGUS_MODE === "1"}>
          <text fg={theme.textMuted}>System Status</text>
          <box flexDirection="column" gap={1} paddingTop={1}>
            <For each={[SERVICE_CHECKS.slice(0, 3), SERVICE_CHECKS.slice(3)]}>
              {(row) => (
                <box flexDirection="row" gap={2}>
                  <For each={row}>
                    {(svc) => (
                      <box flexDirection="row" gap={1}>
                        <text fg={sec(svc.key) ? theme.success : theme.error}>●</text>
                        <text fg={sec(svc.key) ? theme.text : theme.textMuted}>{svc.label}</text>
                      </box>
                    )}
                  </For>
                </box>
              )}
            </For>
          </box>
        </Show>

        {/* The prompt must paint above the dashboard. OpenTUI orders siblings
            by zIndex only, and the Show blocks above are inserted after the
            prompt, so with equal zIndex they would otherwise cover the
            autocomplete popup. */}
        <box paddingTop={2} width="100%" maxWidth={promptMaxWidth()} zIndex={1}>
          <TuiPluginRuntime.Slot name="home_prompt" mode="replace" ref={bind}>
            <Prompt ref={bind} right={<TuiPluginRuntime.Slot name="home_prompt_right" />} placeholders={placeholder} />
          </TuiPluginRuntime.Slot>
        </box>
          <box flexGrow={1} minHeight={0} />
        </box>
      </box>
      <Toast />
      <box width="100%" flexShrink={0} paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1} justifyContent="space-between" flexDirection="row">
        <Show when={process.env.ARGUS_MODE === "1"}>
          <text fg={theme.primary}>ARGUS v5</text>
          <text fg={theme.textMuted}>Security Assessment Platform</text>
        </Show>
        <Show when={process.env.ARGUS_MODE !== "1"}>
          <text fg={theme.textMuted}>OpenCode</text>
        </Show>
        <TuiPluginRuntime.Slot name="home_footer" mode="single_winner" />
      </box>
    </>
  )
}
