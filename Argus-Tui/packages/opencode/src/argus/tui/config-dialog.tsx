/**
 * Interactive /config overlay.
 *
 * Keyboard-first editor for the settings in config/settings.ts:
 *   ↑/↓        move between settings
 *   Tab        cycle the focused setting to its next value (pending only)
 *   Shift+Tab  cycle backwards
 *   Enter      persist the pending value
 *   ctrl+←/→   switch User / Project scope (the scope labels are clickable too)
 *   Esc        discard the pending change and close
 *   Ctrl+C     close without saving
 *   typing     filter the setting list
 *
 * Tab never writes: the pending value is a preview until Enter commits it.
 * A setting controlled by an environment or CLI override is shown read-only,
 * because a file edit could not change what the runtime uses. Saving a value
 * that weakens a guardrail asks for an explicit second confirmation.
 */
import { TextAttributes } from "@opentui/core"
import { For, Show, createMemo, createSignal } from "solid-js"
import { useTheme, selectedForeground } from "@tui/context/theme"
import { useDialog } from "@tui/ui/dialog"
import { useToast } from "@tui/ui/toast"
import { useBindings } from "@tui/keymap"
import {
  ConfigWriteError,
  SETTINGS,
  SETTING_CATEGORIES,
  SOURCE_LABELS,
  cycleChoice,
  displayValue,
  effectLabel,
  isListSetting,
  isReadOnlyInScope,
  parseListInput,
  refreshRuntimeConfig,
  resolveSetting,
  scopePath,
  validateListEntries,
  verifyWritten,
  writeSetting,
  type ConfigScope,
  type ConfigSource,
  type SettingDefinition,
  type SettingResolution,
} from "../config/settings"

export interface ConfigDialogProps {
  /** Pre-fill the search box, e.g. from `/config evidence`. */
  initialQuery?: string
}

type Status = { kind: "info" | "saved" | "error"; text: string }

export function ConfigDialog(props: ConfigDialogProps) {
  const dialog = useDialog()
  const { theme } = useTheme()
  const toast = useToast()
  const fg = selectedForeground(theme)

  const [query, setQuery] = createSignal(props.initialQuery ?? "")
  const [scope, setScope] = createSignal<ConfigScope>("user")
  const [selected, setSelected] = createSignal(0)
  // Pending values keyed by "<scope>:<setting id>": previewed by Tab, cleared on save/discard.
  const [pending, setPending] = createSignal<Record<string, string>>({})
  const [status, setStatus] = createSignal<Status | undefined>()
  // Bumped after a save so every row re-resolves against the files on disk.
  const [revision, setRevision] = createSignal(0)
  const [confirm, setConfirm] = createSignal<{ setting: SettingDefinition; value: string; from: string }>()
  // The target list being typed right now (allowed/blocked targets).
  const [listEdit, setListEdit] = createSignal<{ setting: SettingDefinition; draft: string }>()

  const rows = createMemo(() => {
    const needle = query().trim().toLowerCase()
    if (!needle) return SETTINGS
    return SETTINGS.filter((setting) =>
      [setting.label, setting.category, setting.id, setting.description].some((field) =>
        field.toLowerCase().includes(needle),
      ),
    )
  })

  const current = createMemo<SettingDefinition | undefined>(() => rows()[selected()])

  const resolutions = createMemo(() => {
    revision()
    return new Map(SETTINGS.map((setting) => [setting.id, resolveSetting(setting)]))
  })

  const resolutionOf = (setting: SettingDefinition): SettingResolution =>
    resolutions().get(setting.id) ?? { value: setting.defaultValue, source: "default", inheritedSource: "default" }

  const pendingKey = (setting: SettingDefinition) => `${scope()}:${setting.id}`

  /** The value shown for a row: the pending preview if any, else the effective value. */
  function shownValue(setting: SettingDefinition): string {
    return pending()[pendingKey(setting)] ?? resolutionOf(setting).value
  }

  function move(direction: 1 | -1) {
    const list = rows()
    if (list.length === 0) return
    setSelected((selected() + direction + list.length) % list.length)
  }

  function cycle(direction: 1 | -1) {
    const setting = current()
    if (!setting) return
    if (isListSetting(setting)) {
      // A list has no fixed choices: Tab/Enter open the inline editor with
      // the current effective entries as the draft.
      beginListEdit(setting)
      return
    }
    const resolved = resolutionOf(setting)
    if (isReadOnlyInScope(resolved)) {
      setStatus({
        kind: "info",
        text: `${SOURCE_LABELS[resolved.source]} overrides ${setting.label} — change that source instead.`,
      })
      return
    }
    const next = cycleChoice(setting, shownValue(setting), direction)
    setPending((values) => ({ ...values, [pendingKey(setting)]: next }))
    setStatus({
      kind: "info",
      text: `${setting.label}: ${displayValue(setting, next)} (pending) — Enter to save, Esc to discard.`,
    })
  }

  let searchInput: { focus?: () => void; isDestroyed?: boolean } | undefined

  /** Return focus to the search box once an inline edit ends. */
  function endListEdit() {
    setListEdit(undefined)
    setTimeout(() => {
      if (!searchInput || searchInput.isDestroyed) return
      searchInput.focus?.()
    }, 1)
  }

  function beginListEdit(setting: SettingDefinition) {
    const resolved = resolutionOf(setting)
    if (isReadOnlyInScope(resolved)) {
      setStatus({
        kind: "info",
        text: `${SOURCE_LABELS[resolved.source]} overrides ${setting.label} — change that source instead.`,
      })
      return
    }
    setListEdit({ setting, draft: resolved.value === "" ? "" : resolved.value })
    setStatus({
      kind: "info",
      text: `${setting.label}: type hosts/globs separated by commas. Enter to save, Esc to cancel.`,
    })
  }

  function switchScope(direction: 1 | -1) {
    setScope((at) => (direction === 1 ? (at === "user" ? "project" : "user") : at === "project" ? "user" : "project"))
  }

  async function save() {
    const approval = confirm()
    if (approval) {
      setConfirm(undefined)
      await persist(approval.setting, approval.value)
      return
    }

    const setting = current()
    if (!setting) return
    if (isListSetting(setting)) {
      const editing = listEdit()
      if (!editing || editing.setting.id !== setting.id) {
        beginListEdit(setting)
        return
      }
      // Enter inside the editor commits the parsed list (never a "NONE"
      // collapse of invalid or empty input into an allow-all policy).
      const entries = parseListInput(editing.draft)
      const invalid = validateListEntries(entries)
      if (invalid) {
        setStatus({ kind: "error", text: `Not saved: ${invalid}` })
        return
      }
      if (entries.length === 0) {
        setStatus({
          kind: "info",
          text: "Not saved: an empty list is not a policy. Use NONE by clearing the file entry, or add at least one entry.",
        })
        return
      }
      const value = entries.join(", ")
      endListEdit()
      if (setting.securitySensitive && weakensGuardrail(setting, value, resolutionOf(setting).value)) {
        setConfirm({ setting, value, from: resolutionOf(setting).value })
        return
      }
      await persist(setting, value)
      return
    }
    const resolved = resolutionOf(setting)
    if (isReadOnlyInScope(resolved)) {
      setStatus({ kind: "info", text: `${SOURCE_LABELS[resolved.source]} overrides ${setting.label} — nothing saved.` })
      return
    }
    const value = pending()[pendingKey(setting)]
    if (value === undefined) {
      setStatus({ kind: "info", text: `${setting.label} is unchanged. Tab to choose a value first.` })
      return
    }
    if (setting.securitySensitive && weakensGuardrail(setting, value, resolved.value)) {
      setConfirm({ setting, value, from: resolved.value })
      return
    }
    await persist(setting, value)
  }

  async function persist(setting: SettingDefinition, value: string) {
    try {
      const result = writeSetting(setting, scope(), value)
      // Never announce a save before the file is written and verified.
      if (!verifyWritten(setting, scope(), value)) {
        setStatus({ kind: "error", text: `Wrote ${result.path} but could not verify ${setting.label}.` })
        toast.show({ variant: "error", title: "Config", message: `Could not verify ${setting.label} in ${result.path}` })
        return
      }
      await refreshRuntimeConfig()
      setPending((values) => {
        const next = { ...values }
        delete next[pendingKey(setting)]
        return next
      })
      setRevision((value) => value + 1)
      const text = `Saved ✓ ${setting.label} = ${displayValue(setting, value)} (${scope()} config). ${effectLabel(setting)}`
      setStatus({ kind: "saved", text })
      toast.show({ variant: "success", title: "Config saved", message: text })
    } catch (err) {
      const message =
        err instanceof ConfigWriteError ? err.message : `Could not save ${setting.label}: ${(err as Error).message}`
      setStatus({ kind: "error", text: message })
      toast.show({ variant: "error", title: "Config save failed", message })
    }
  }

  useBindings(() => ({
    // Above the managed textarea layer: the focused search input would
    // otherwise consume Return (submit), Tab and the arrow keys before the
    // overlay's dialog semantics see them (same reason dialog-prompt does).
    priority: 1,
    bindings: [
      { key: "up,ctrl+p", desc: "Previous setting", group: "Config", cmd: () => !confirm() && move(-1) },
      { key: "down,ctrl+n", desc: "Next setting", group: "Config", cmd: () => !confirm() && move(1) },
      { key: "tab", desc: "Next value", group: "Config", cmd: () => !confirm() && cycle(1) },
      { key: "shift+tab", desc: "Previous value", group: "Config", cmd: () => !confirm() && cycle(-1) },
      { key: "return", desc: "Save value", group: "Config", cmd: () => void save() },
      { key: "ctrl+left", desc: "User scope", group: "Config", cmd: () => !confirm() && switchScope(-1) },
      { key: "ctrl+right", desc: "Project scope", group: "Config", cmd: () => !confirm() && switchScope(1) },
      {
        key: "escape",
        desc: "Cancel list edit",
        group: "Config",
        // While the inline list editor is open, Esc cancels only that edit;
        // the dialog's own Esc (close) is handled below when it is not.
        cmd: () => {
          if (!listEdit()) return false
          endListEdit()
          setStatus({ kind: "info", text: "List edit cancelled." })
          return true
        },
      },
    ],
  }))

  return (
    <box paddingLeft={2} paddingRight={2} gap={1} paddingBottom={1}>
      <box flexDirection="row" justifyContent="space-between">
        <text fg={theme.text} attributes={TextAttributes.BOLD}>
          ARGUS CONFIGURATION
        </text>
        <text fg={theme.textMuted} onMouseUp={() => dialog.clear()}>
          esc
        </text>
      </box>

      <Show when={!confirm()} fallback={<ConfirmPanel setting={confirm()!.setting} value={confirm()!.value} from={confirm()!.from} />}>
        <box flexDirection="row" gap={2}>
          <text fg={theme.textMuted} flexShrink={0} wrapMode="none">
            Scope:
          </text>
          <For each={["user", "project"] as const}>
            {(at) => (
              <text
                fg={at === scope() ? theme.primary : theme.textMuted}
                attributes={at === scope() ? TextAttributes.BOLD : undefined}
                flexShrink={0}
                wrapMode="none"
                onMouseUp={() => setScope(at)}
              >
                {at === scope() ? `[ ${at === "user" ? "User" : "Project"} ]` : ` ${at === "user" ? "User" : "Project"} `}
              </text>
            )}
          </For>
          <text fg={theme.textMuted} wrapMode="none" overflow="hidden">
            {scopePath(scope())}
          </text>
        </box>

        <input
          onInput={(value) => {
            setQuery(value)
            setSelected(0)
          }}
          focusedBackgroundColor={theme.backgroundPanel}
          cursorColor={theme.primary}
          focusedTextColor={theme.textMuted}
          ref={(input) => {
            searchInput = input
            input.traits = { status: "SEARCH" }
            setTimeout(() => {
              if (!input || input.isDestroyed) return
              input.focus()
            }, 1)
          }}
          placeholder="Search settings..."
          placeholderColor={theme.textMuted}
        />

        <Show when={listEdit()}>
          {(editing) => (
            <box gap={0}>
              <text fg={theme.accent} attributes={TextAttributes.BOLD}>
                {editing().setting.label} ({scope()} scope)
              </text>
              <input
                onInput={(value) => setListEdit({ ...editing(), draft: value })}
                value={editing().draft}
                focusedBackgroundColor={theme.backgroundPanel}
                cursorColor={theme.primary}
                focusedTextColor={theme.text}
                placeholder="host1.example.com, *.example.com"
                placeholderColor={theme.textMuted}
                ref={(input) => {
                  input.traits = { status: "LIST" }
                  setTimeout(() => {
                    if (!input || input.isDestroyed) return
                    input.focus()
                  }, 1)
                }}
              />
              <text fg={theme.textMuted}>
                {parseListInput(editing().draft).length} entr{parseListInput(editing().draft).length === 1 ? "y" : "ies"} · Enter save · Esc cancel
              </text>
            </box>
          )}
        </Show>

        <Show
          when={rows().length > 0}
          fallback={
            <box paddingLeft={1}>
              <text fg={theme.textMuted}>No settings match "{query()}"</text>
            </box>
          }
        >
          <box flexGrow={1} flexShrink={1}>
            <For each={SETTING_CATEGORIES}>
              {(category) => {
                const group = createMemo(() => rows().filter((setting) => setting.category === category))
                return (
                  <Show when={group().length > 0}>
                    <box paddingTop={1} paddingLeft={1}>
                      <text fg={theme.accent} attributes={TextAttributes.BOLD}>
                        {category}
                      </text>
                    </box>
                    <For each={group()}>
                      {(setting) => {
                        const active = createMemo(() => current()?.id === setting.id)
                        const resolved = createMemo(() => resolutions().get(setting.id))
                        const dirty = createMemo(() => pending()[pendingKey(setting)] !== undefined)
                        return (
                          <box
                            flexDirection="row"
                            gap={1}
                            paddingLeft={active() ? 1 : 3}
                            paddingRight={2}
                            backgroundColor={active() ? theme.primary : undefined}
                            onMouseUp={() => setSelected(rows().findIndex((row) => row.id === setting.id))}
                          >
                            <text
                              flexGrow={1}
                              fg={active() ? fg : theme.text}
                              attributes={active() ? TextAttributes.BOLD : undefined}
                              wrapMode="none"
                              overflow="hidden"
                            >
                              {active() ? "> " : ""}
                              {setting.label}
                            </text>
                            <text fg={active() ? fg : dirty() ? theme.warning : theme.textMuted} flexShrink={0}>
                              [{displayValue(setting, shownValue(setting))}
                              {dirty() ? "*" : ""}]
                            </text>
                            <text fg={active() ? fg : sourceColor(resolved()?.source ?? "default", theme)} flexShrink={0}>
                              {SOURCE_LABELS[resolved()?.source ?? "default"]}
                              {/* The effective value is global; mark the rows the
                                  selected scope's file actually sets, so an edit
                                  there is visible even when a higher source wins. */}
                              <Show when={resolved()?.source === scope() || resolved()?.inheritedSource === scope()}>
                                <span> ·EDITED</span>
                              </Show>
                            </text>
                          </box>
                        )
                      }}
                    </For>
                  </Show>
                )
              }}
            </For>
          </box>
        </Show>

        <Show when={current()}>
          {(setting) => (
            <text fg={theme.textMuted} wrapMode="word">
              {setting().description}
              <Show when={isListSetting(setting())}> · comma-separated list</Show>
            </text>
          )}
        </Show>

        <Show when={status()}>
          {(value) => (
            <text
              fg={value().kind === "error" ? theme.error : value().kind === "saved" ? theme.success : theme.textMuted}
              wrapMode="word"
            >
              {value().text}
            </text>
          )}
        </Show>

        <box paddingTop={1}>
          <text>
            <span style={{ fg: theme.text }}>
              <b>↑↓</b>
            </span>
            <span style={{ fg: theme.textMuted }}> Navigate </span>
            <span style={{ fg: theme.text }}>
              <b>Tab</b>
            </span>
            <span style={{ fg: theme.textMuted }}> Change </span>
            <span style={{ fg: theme.text }}>
              <b>Enter</b>
            </span>
            <span style={{ fg: theme.textMuted }}> Save </span>
            <span style={{ fg: theme.text }}>
              <b>Esc</b>
            </span>
            <span style={{ fg: theme.textMuted }}> Close</span>
          </text>
        </box>
      </Show>
    </box>
  )
}

function ConfirmPanel(props: { setting: SettingDefinition; value: string; from: string }) {
  const { theme } = useTheme()
  return (
    <box gap={1}>
      <text fg={theme.warning} attributes={TextAttributes.BOLD}>
        Confirm security-sensitive change
      </text>
      <text fg={theme.text}>
        Change <b>{props.setting.label}</b> from <b>{displayValue(props.setting, props.from)}</b> to{" "}
        <b>{displayValue(props.setting, props.value)}</b>?
      </text>
      <text fg={theme.textMuted} wrapMode="word">
        This can weaken Argus's target-scope or approval safeguards. Engagement authorization, scope validation and
        the egress boundary remain enforced regardless.
      </text>
      <text fg={theme.textMuted}>
        <b>Enter</b> save anyway · <b>Esc</b> cancel
      </text>
    </box>
  )
}

function sourceColor(source: ConfigSource, theme: ReturnType<typeof useTheme>["theme"]) {
  if (source === "environment" || source === "cli") return theme.warning
  if (source === "project") return theme.info
  if (source === "user") return theme.success
  return theme.textMuted
}

/**
 * True when the new value removes a guardrail the old value provided.
 *
 * Errs toward confirmation: only a change that provably cannot broaden
 * authorization or shrink a denylist skips it.
 */
export function weakensGuardrail(setting: SettingDefinition, next: string, previous: string): boolean {
  if (setting.id === "features.approval_gates") return previous === "true" && next === "false"
  if (setting.id === "security.scope.mode") {
    const strength: Record<string, number> = { open: 0, warn: 1, allowlist: 2 }
    return (strength[next] ?? 0) < (strength[previous] ?? 0)
  }
  if (setting.id === "security.scope.git_host_policy") return previous === "allowlist" && next === "allow_all"

  const entries = (value: string) => value.split(",").map((entry) => entry.trim()).filter(Boolean)
  if (setting.id === "security.scope.allowed_targets") {
    const before = entries(previous)
    const after = entries(next)
    // Any entry that was not already allowed broadens authorization (a
    // same-count swap included), and an empty allowlist disables it entirely.
    return after.some((entry) => !before.includes(entry)) || (after.length === 0 && before.length > 0)
  }
  if (setting.id === "security.scope.blocked_targets") {
    const before = entries(previous)
    const after = entries(next)
    // Losing any blocked entry (removal or same-count replacement) weakens the
    // denylist; adding entries only strengthens it.
    return before.some((entry) => !after.includes(entry))
  }
  return setting.id === "storage.encryption.enabled" && previous === "true" && next === "false"
}

/** Open the overlay from a slash command or another dialog. */
export function showConfigDialog(dialog: ReturnType<typeof useDialog>, initialQuery?: string): void {
  dialog.replace(() => <ConfigDialog initialQuery={initialQuery} />)
}
