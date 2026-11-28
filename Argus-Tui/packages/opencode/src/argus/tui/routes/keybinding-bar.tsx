/**
 * Shared footer for the Argus routes.
 *
 * Every Argus route replaces the session view entirely, so the prompt — and
 * with it the only obvious way back — is not on screen. The scan view was a
 * dead end that could only be left by quitting the application, and the other
 * routes had the same hole.
 *
 * The bar binds escape and draws the hint in one place, so a route cannot show
 * an action it does not handle, nor handle one it does not advertise. Routes
 * with their own keys (e.g. `r` to retry a failed run) pass them as `hints` and
 * bind them next to the bar.
 */
import { For, Show } from "solid-js"
import { useKeyboard } from "@opentui/solid"
import { useTheme } from "@tui/context/theme"
import { useRoute } from "@tui/context/route"

/** One advertised action, bound by the route that passes it in. */
export interface KeyHint {
  /** Key that triggers the action, e.g. "r". */
  keys: string
  /** What the action does, e.g. "retry". */
  label: string
}

export interface ArgusKeybindingBarProps {
  /** Extra hints drawn after the back hint. */
  hints?: KeyHint[]
  /**
   * Set false on the landing route, where "back" would navigate to itself.
   * Its hints are still drawn.
   */
  back?: boolean
}

/**
 * Back navigation for Argus routes: the dashboard in ARGUS mode, home
 * otherwise. Exposed so a route can reuse it for its own clickable actions.
 */
export function useArgusBack() {
  const router = useRoute()
  const argusMode = process.env["ARGUS_MODE"] === "1"
  return {
    label: argusMode ? "dashboard" : "home",
    goBack: () => router.navigate(argusMode ? { type: "dashboard" } : { type: "home" }),
  }
}

export function ArgusKeybindingBar(props: ArgusKeybindingBarProps) {
  const { theme } = useTheme()
  const { goBack, label } = useArgusBack()
  const showBack = () => props.back !== false

  useKeyboard((evt) => {
    if (!showBack() || evt.name !== "escape") return
    evt.preventDefault()
    evt.stopPropagation()
    goBack()
  })

  return (
    <box
      flexDirection="row"
      gap={2}
      paddingTop={1}
      onMouseUp={() => {
        if (showBack()) goBack()
      }}
    >
      <Show when={showBack()}>
        <text fg={theme.textMuted}>esc back to {label}</text>
      </Show>
      <For each={props.hints ?? []}>
        {(hint) => (
          <text fg={theme.textMuted}>
            {hint.keys} {hint.label}
          </text>
        )}
      </For>
    </box>
  )
}
