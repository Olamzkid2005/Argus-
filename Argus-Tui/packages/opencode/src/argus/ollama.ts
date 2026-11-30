/**
 * Local Ollama model lifecycle helpers for Argus sessions.
 *
 * The local planner (Qwen3-8B, CPU-only on this machine) stays resident in
 * Ollama after the TUI exits, and an abandoned generation keeps burning CPU
 * indefinitely. Unloading it on exit returns the machine to idle.
 *
 * Everything here is best-effort and never throws: a failed unload must not
 * break or delay shutdown.
 */

const DEFAULT_MODEL = "qwen3-8b-nothink"
const FETCH_TIMEOUT_MS = 4000

function ollamaBaseUrl(): string {
  const raw = (process.env.OLLAMA_HOST_URL ?? process.env.OLLAMA_HOST ?? "http://localhost:11434").trim()
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`
  return withScheme.replace(/\/+$/, "")
}

function sameModel(loaded: string, want: string): boolean {
  const a = loaded.toLowerCase()
  const b = want.toLowerCase()
  return a === b || a.startsWith(b + ":")
}

/**
 * Unload the resident local planner model, if it is currently loaded.
 * No-op unless ARGUS_MODE=1. Checks /api/ps first so a missing model is
 * never loaded just to unload it. Never throws.
 */
export async function unloadLocalModelOnExit(): Promise<void> {
  if (process.env.ARGUS_MODE !== "1") return
  try {
    const base = ollamaBaseUrl()
    const want = (process.env.ARGUS_LOCAL_MODEL ?? DEFAULT_MODEL).trim() || DEFAULT_MODEL
    const ps = await fetch(`${base}/api/ps`, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) })
    if (!ps.ok) return
    const data = (await ps.json()) as { models?: { name?: string; model?: string }[] }
    const loaded = (data.models ?? [])
      .map((m) => m.name ?? m.model ?? "")
      .find((name) => name !== "" && sameModel(name, want))
    if (!loaded) return
    await fetch(`${base}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: loaded, keep_alive: 0, stream: false }),
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    }).then(
      (res) => res.arrayBuffer().catch(() => undefined),
      () => undefined,
    )
  } catch {
    // Best-effort: shutdown proceeds regardless.
  }
}
