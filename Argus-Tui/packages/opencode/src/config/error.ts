export * as ConfigLoadError from "./error"

import { Schema } from "effect"
import { Redaction } from "@opencode-ai/core/util/redaction"
import { InvalidError, JsonError } from "@opencode-ai/core/v1/config/error"

/**
 * Typed configuration failures.
 *
 * `ConfigParse.jsonc()` and `ConfigParse.schema()` throw synchronously, so inside an
 * Effect workflow those throws become **defects**: not recoverable, not attributable
 * to a stage, and impossible to tell apart from a programming bug. This module is the
 * boundary that turns the *recognised* configuration exceptions into ordinary typed
 * failures while leaving everything else a defect.
 *
 * Nothing here is permissive. A typed failure still fails the load; it only makes the
 * failure composable, classifiable and safe to report.
 */

/** Which step of loading one configuration source failed. */
export const Stage = Schema.Literals(["jsonc", "schema", "variable"]).annotate({ identifier: "ConfigLoadStage" })
export type Stage = Schema.Schema.Type<typeof Stage>

/** A single validation issue, already stripped of any configuration value. */
export const Issue = Schema.Struct({
  path: Schema.Array(Schema.String),
  message: Schema.String,
}).annotate({ identifier: "ConfigLoadIssue" })
export type Issue = Schema.Schema.Type<typeof Issue>

export class LoadError extends Schema.TaggedErrorClass<LoadError>()("ConfigLoadError", {
  /** The configuration source: a file path, a URL or a virtual source name. */
  source: Schema.String,
  stage: Stage,
  /** Short, value-free summary suitable for a log line. */
  message: Schema.String,
  issues: Schema.Array(Issue),
  /** The original exception, kept for debugging. Never logged directly. */
  cause: Schema.optional(Schema.Unknown),
}) {}

/**
 * Messages that are safe to keep verbatim because they name positions or keys rather
 * than values. Effect's formatter puts the received value into most messages
 * (`Expected array, got "nope"`) and into the root-level union failure (the whole
 * object), so everything outside this allowlist is replaced.
 */
function safeIssueMessage(message: string): string {
  if (message === "Missing key") return message
  if (message.startsWith("Unrecognized key")) return message
  return "invalid value"
}

/** Reduce one issue to `{ path, message }` where the message cannot contain user data. */
export function sanitizeIssue(input: { message?: unknown; path?: unknown }): Issue {
  const path = Array.isArray(input.path) ? input.path.map(String) : []
  const raw = typeof input.message === "string" ? input.message : ""
  return { path, message: Redaction.redactText(safeIssueMessage(raw)) }
}

/** Turn a thrown configuration exception into a typed failure, or `undefined` if it
 * is not a recognised configuration error (in which case it must stay a defect). */
export function fromThrown(stage: Stage, source: string, thrown: unknown): LoadError | undefined {
  if (JsonError.isInstance(thrown)) {
    return new LoadError({
      source: thrown.data.path || source,
      stage: "jsonc",
      // Intentionally not the raw input: parse.ts only reports codes and positions.
      message: Redaction.redactText(thrown.data.message ?? "invalid JSONC"),
      issues: [],
      cause: thrown,
    })
  }

  if (InvalidError.isInstance(thrown)) {
    const issues = (thrown.data.issues ?? []).map(sanitizeIssue)
    const message =
      thrown.data.message ??
      (issues.length ? issues.map((issue) => issue.message).join("; ") : "configuration does not match the schema")
    return new LoadError({
      source: thrown.data.path || source,
      stage,
      message: Redaction.redactText(message),
      issues,
      cause: thrown,
    })
  }

  return undefined
}

/** One-line, value-free description for diagnostics. */
export function describe(error: LoadError): string {
  const where = error.source || "configuration"
  const detail = error.issues.length
    ? error.issues
        .slice(0, 3)
        .map((issue) => (issue.path.length ? `${issue.path.join(".")}: ${issue.message}` : issue.message))
        .join("; ")
    : error.message
  return `${error.stage} error in ${where}: ${detail}`
}
