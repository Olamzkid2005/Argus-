import type { Config } from "@/config/config"
import { ConfigV1 } from "@opencode-ai/core/v1/config/config"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import type { Provider } from "@/provider/provider"
import { ProviderTransform } from "@/provider/transform"
import type { MessageV2 } from "./message-v2"

const COMPACTION_BUFFER = 20_000

/**
 * Hard ceiling for automatic compaction, in tokens.
 *
 * Custom OpenAI-compatible models (e.g. the refuseless/qwen4 entries in
 * opencode.json) declare no `limit`, so `model.limit.context` is 0 and
 * `usable()` returns 0. The old `context === 0` guard then disabled auto
 * compaction entirely and the session grew until the API rejected it.
 *
 * Compaction must always fire by 500k tokens:
 *  - unknown context (0) → use 500k as the threshold;
 *  - huge context (>500k) → still compact at 500k, never later;
 *  - smaller context → keep the model's own safe limit (never overflow).
 */
export const COMPACTION_MAX_THRESHOLD = 500_000

export function usable(input: { cfg: ConfigV1.Info; model: Provider.Model; outputTokenMax?: number }) {
  const context = input.model.limit.context
  if (context === 0) return 0

  const reserved =
    input.cfg.compaction?.reserved ??
    Math.min(COMPACTION_BUFFER, ProviderTransform.maxOutputTokens(input.model, input.outputTokenMax))
  return input.model.limit.input
    ? Math.max(0, input.model.limit.input - reserved)
    : Math.max(0, context - ProviderTransform.maxOutputTokens(input.model, input.outputTokenMax))
}

export function isOverflow(input: {
  cfg: ConfigV1.Info
  tokens: SessionV1.Assistant["tokens"]
  model: Provider.Model
  outputTokenMax?: number
}) {
  if (input.cfg.compaction?.auto === false) return false

  const count =
    input.tokens.total || input.tokens.input + input.tokens.output + input.tokens.cache.read + input.tokens.cache.write
  const modelLimit = usable(input)
  // Unknown model context (0) or a very large one still compacts at the
  // 500k ceiling; a smaller model keeps its own limit so it cannot overflow.
  const threshold =
    modelLimit > 0
      ? Math.min(modelLimit, COMPACTION_MAX_THRESHOLD)
      : COMPACTION_MAX_THRESHOLD
  return count >= threshold
}
