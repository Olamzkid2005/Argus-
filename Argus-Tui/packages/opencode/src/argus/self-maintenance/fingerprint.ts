/**
 * Failure fingerprinting — one identity per distinct Argus defect.
 *
 * Duplicate failures must update the existing incident instead of spawning
 * another fixer. The fingerprint is derived from the component, exception
 * type, normalized stack location and operation; volatile values (line/column
 * numbers, ids, timestamps, absolute paths) are stripped so the same defect
 * recurrences collapse to one key.
 */

import { createHash } from "node:crypto"

export interface FingerprintInput {
  component: string
  errorType: string
  message?: string
  stack?: string
  operation?: string
  tool?: string
}

/** Normalize a message so instance-specific values do not split a fingerprint. */
function normalizeMessage(message: string | undefined): string {
  if (!message) return ""
  return message
    .toLowerCase()
    .replace(/0x[0-9a-f]+/g, "#")
    .replace(/\d+/g, "#")
    .replace(/['"`][^'"`]{0,80}['"`]/g, "'#'")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120)
}

/** Normalize a single stack frame to `function@file` (drops line/col and abs prefix). */
function normalizeFrame(line: string): string | undefined {
  const trimmed = line.trim()
  if (trimmed.length === 0) return undefined
  // V8: "at fn (/abs/path/file.ts:12:34)" or "at /abs/path/file.ts:12:34"
  const fnMatch = trimmed.match(/^at\s+([^(]+?)\s*\((.+)\)$/)
  const bareMatch = trimmed.match(/^at\s+(.+)$/)
  const raw = fnMatch ? fnMatch[1] : bareMatch ? bareMatch[1].replace(/:\d+(?::\d+)?$/, "") : trimmed
  const location = fnMatch ? fnMatch[2] : trimmed
  const fileMatch = location.match(/([^()\s]+?)(?::\d+){1,2}\)?$/)
  const file = fileMatch ? fileMatch[1] : location
  const normalizedFile = file
    .replace(/\\/g, "/")
    .replace(/^.*?((?:packages|src|test)\/)/, "$1")
    .replace(/^.*node_modules\//, "node_modules/")
  const normalizedFn = (raw ?? "").replace(/\s+/g, " ").trim()
  const shortFn = /^at\s/.test(normalizedFn) || normalizedFn.length > 80 ? "" : normalizedFn
  return shortFn ? `${shortFn}@${normalizedFile}` : normalizedFile
}

/** Extract up to `limit` normalized Argus/source frames from a stack trace. */
export function normalizeStack(stack: string | undefined, limit = 4): string[] {
  if (!stack) return []
  const frames = stack
    .split("\n")
    .filter((line) => /^\s*at\s/.test(line) || /[\\/]src[\\/].*:\d+/.test(line))
    .map(normalizeFrame)
    .filter((frame): frame is string => Boolean(frame))
  // Prefer Argus source frames but keep order; drop node_modules unless nothing else.
  const argus = frames.filter((frame) => !frame.startsWith("node_modules/"))
  const chosen = (argus.length > 0 ? argus : frames).slice(0, limit)
  return chosen
}

export function fingerprintFailure(input: FingerprintInput): string {
  const frames = normalizeStack(input.stack)
  const material = [
    input.component.trim().toLowerCase(),
    input.errorType.trim(),
    input.operation?.trim().toLowerCase() ?? "",
    input.tool?.trim().toLowerCase() ?? "",
    normalizeMessage(input.message),
    frames.join("|"),
  ].join("\u0000")
  return createHash("sha256").update(material).digest("hex").slice(0, 32)
}
