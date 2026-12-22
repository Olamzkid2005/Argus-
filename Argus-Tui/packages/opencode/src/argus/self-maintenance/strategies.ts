/**
 * Repair strategies.
 *
 * The fixer engine enforces investigation, isolation, risk gating, verification
 * and commit. A strategy proposes the *correction* (or declares the defect
 * unconfirmed / high risk). Strategies are loaded by module path so a
 * provider-agnostic, LLM-backed or scripted strategy can be plugged in without
 * changing the engine, and a missing strategy degrades safely to
 * "unconfirmed" rather than editing anything.
 */

import { pathToFileURL } from "url"
import type { RepairProposal, RepairStrategy, RepairStrategyInput } from "./types"

export function createScriptedStrategy(
  handler: (input: RepairStrategyInput) => RepairProposal | Promise<RepairProposal>,
  name = "scripted",
): RepairStrategy {
  return {
    name,
    propose: async (input: RepairStrategyInput) => handler(input),
  }
}

/** A strategy that never edits code — safe fallback when none is configured. */
export const unavailableStrategy: RepairStrategy = {
  name: "unavailable",
  propose(): RepairProposal {
    return {
      kind: "unconfirmed",
      reason: "no autonomous correction strategy is configured for this installation",
    }
  },
}

export async function loadStrategy(specifier: string | undefined): Promise<RepairStrategy> {
  if (!specifier || specifier.trim().length === 0) return unavailableStrategy
  try {
    const url = specifier.startsWith("file:") || specifier.startsWith("/")
      ? pathToFileURL(specifier).href
      : specifier
    const mod = (await import(url)) as Record<string, unknown>
    const factory = mod.createStrategy
    if (typeof factory === "function") {
      const strategy = (factory as () => RepairStrategy)()
      if (strategy && typeof strategy.propose === "function") return strategy
    }
    const candidate = (mod.default ?? mod.strategy) as unknown
    if (candidate && typeof (candidate as RepairStrategy).propose === "function") {
      return candidate as RepairStrategy
    }
  } catch {
    // Fall through to the safe fallback; loading a strategy must never crash.
  }
  return unavailableStrategy
}
