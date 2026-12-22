/**
 * Non-blocking repair visibility.
 *
 * Surfaces a small toast when a repair starts or finishes. No dialog, no
 * navigation, no operator interaction and no blocking: listeners are called
 * synchronously with a try/catch each, and the TUI event is fire-and-forget on
 * the existing GlobalBus/EventV2 bridge (`tui.toast.show`), the same path MCP
 * authentication warnings already use.
 */

import { GlobalBus } from "@/bus/global"
import { redactSecrets } from "./redaction"

export type RepairNoticeKind = "repair_started" | "repair_verified" | "repair_escalated" | "repair_failed"

export interface RepairNotice {
  kind: RepairNoticeKind
  repairId: string
  title: string
  message: string
  variant: "info" | "success" | "warning" | "error"
  duration: number
}

const listeners = new Set<(notice: RepairNotice) => void>()

export function subscribeRepairNotices(listener: (notice: RepairNotice) => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function buildNotice(kind: RepairNoticeKind, repairId: string, detail: string): RepairNotice {
  const message = redactSecrets(detail, 300)
  switch (kind) {
    case "repair_started":
      return { kind, repairId, title: "Internal repair running", message: message || "A background fixer is investigating an internal defect.", variant: "info", duration: 6000 }
    case "repair_verified":
      return { kind, repairId, title: "Internal repair verified", message: message || "A verified patch is awaiting integration.", variant: "success", duration: 8000 }
    case "repair_escalated":
      return { kind, repairId, title: "Internal repair escalated", message: message || "A high-risk finding was submitted to the Authority Coordinator.", variant: "warning", duration: 10000 }
    default:
      return { kind, repairId, title: "Internal repair failed", message: message || "The fixer could not complete the repair.", variant: "error", duration: 8000 }
  }
}

/** Deliver a notice to listeners and (best-effort) to the TUI as a toast. */
export function notifyRepair(notice: RepairNotice): void {
  for (const listener of Array.from(listeners)) {
    try {
      listener(notice)
    } catch {
      // A subscriber must never affect the repair flow.
    }
  }
  try {
    GlobalBus.emit("event", {
      payload: {
        id: `self-repair-${notice.repairId}-${Date.now()}`,
        type: "tui.toast.show",
        properties: {
          title: notice.title,
          message: notice.message,
          variant: notice.variant,
          duration: notice.duration,
        },
      },
    })
  } catch {
    // The TUI event bus is optional (e.g. in a headless worker/test).
  }
}
