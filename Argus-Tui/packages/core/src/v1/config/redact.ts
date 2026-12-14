export * as ConfigRedact from "./redact"

import { Redaction } from "../../util/redaction"

/**
 * Safe rendering for configuration diagnostics.
 *
 * Schema failures and parse errors are shown to users, written to logs and returned by
 * the HTTP API. Effect's formatter puts the received value into its messages
 * (`Expected string, got "..."`), and at the root of a failed union it dumps the whole
 * object — so a validation message can carry API keys, OAuth client secrets, headers
 * and environment values straight into those surfaces.
 *
 * This is the single place that decides what may leave the process. It is shared by the
 * CLI, the desktop app and the HTTP error middleware so the three cannot drift apart.
 *
 * What survives: source paths, issue paths, missing and unknown field names, the
 * expected shape ("Expected string"), and any other value-free description.
 * What does not: the received value, and anything the redaction rules recognise as a
 * credential.
 */

export interface ConfigIssue {
  path: string[]
  message: string
}

/** Longest message kept. Type specs can be long; values never need to be. */
const MAX_MESSAGE = 200

/** Issue lists are truncated so one broken document cannot flood a response or log. */
const MAX_ISSUES = 20

/**
 * Effect renders echoed input as `..., got <value>` (and `got:` in some versions).
 * Everything from that marker on is the user's data.
 */
const VALUE_ECHO = /\bgot\b[\s:]/

/**
 * Sanitize one configuration message.
 *
 * The value echo is removed before anything else, because `Redaction.redactText` alone
 * does not recognise every secret shape in that position (a `sk-live-…` value inside
 * `Expected string, got "…"` survives its patterns untouched).
 */
export function redactMessage(input: unknown): string {
  let text = typeof input === "string" ? input.trim() : ""
  if (!text) return ""

  const echo = text.search(VALUE_ECHO)
  if (echo >= 0) text = text.slice(0, echo).replace(/[\s,:;]+$/, "")

  // Nothing usable before the marker, or the message is a bare serialized value.
  if (!text || /^[[{]/.test(text)) return "invalid value"

  // Second line of defence for credentials that appear by key or by well-known shape.
  text = Redaction.redactText(text)

  return text.length > MAX_MESSAGE ? `${text.slice(0, MAX_MESSAGE)}…` : text
}

/** Sanitize one validation issue, keeping its path. */
export function redactIssue(input: unknown): ConfigIssue | undefined {
  if (typeof input !== "object" || input === null) return undefined
  const path = "path" in input && Array.isArray(input.path) ? input.path.map(String) : []
  const message = redactMessage("message" in input ? input.message : undefined)
  return { path, message: message || "invalid value" }
}

/** Sanitize a list of validation issues. */
export function redactIssues(input: unknown): ConfigIssue[] {
  if (!Array.isArray(input)) return []
  return input
    .slice(0, MAX_ISSUES)
    .map(redactIssue)
    .filter((issue): issue is ConfigIssue => issue !== undefined)
}
