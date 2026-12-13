/**
 * Shared secret redaction for exported text and Argus reports.
 *
 * The implementation lives in `@opencode-ai/core/util/redaction` so the session
 * persistence path, diagnostic logs and reporting share one rule set. The two
 * entry points differ only in name: reporting code reads better with
 * `redactSecrets`, while persistence code uses `redactText`/`redactValue`.
 */
import { redactText } from "@opencode-ai/core/util/redaction"

export function redactSecrets(text: string): string {
  return redactText(text)
}
