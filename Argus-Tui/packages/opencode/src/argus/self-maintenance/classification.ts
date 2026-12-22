/**
 * Failure classification — decide whether a runtime failure is a genuine
 * Argus-side code defect or an expected external condition.
 *
 * Only `internal_defect` is dispatched to the repair workflow. Everything else
 * (target failures, network, config, permission, policy denials, environmental
 * limits, third-party failures and already-handled transient errors) is
 * deliberately excluded so the fixer never invents a source defect from an
 * operational error.
 *
 * The taxonomy mirrors `argus-workers/error_classifier.py` and the policy
 * refusal rules in `argus-workers/runtime/engagement_policy.py`, adapted to the
 * TypeScript runtime where most Argus-side failures surface.
 */

import type { FailureCategory, FailureClassification } from "./types"

/** Error names / classes that signal an expected denial or external condition. */
const POLICY_DENIAL_PATTERNS: RegExp[] = [
  /\bPolicyDenied\b/i,
  /\bPolicyDecision\b/i,
  /\bdenied by (the )?engagement policy\b/i,
  /\bnot in (the )?policy allowlist\b/i,
  /\bpolicy\.(denied|refused|invalid|unavailable)\b/i,
  /\btarget\.(excluded|not_in_policy_allowlist|port|protocol)\b/i,
  /\bmethod\.(prohibited|not_permitted|unmapped_tool)\b/i,
  /\bauthentication\.(missing|context|prerequisites|expired)\b/i,
  /\bScopeViolationError\b/i,
  /\bScopeAuthorityUnavailable\b/i,
  /\bBrowserScopeError\b/i,
  /\bBrowserEgressScopeError\b/i,
  /\boutside (the )?(engagement |authorized )?scope\b/i,
]

const PERMISSION_PATTERNS: RegExp[] = [
  /\bPermissionV2?\.(Denied|Rejected|Corrected)Error\b/i,
  /\bPermission(Denied|Rejected|Corrected)Error\b/i,
  /\bQuestion(Rejected|Denied)Error\b/i,
  /\bpermission (denied|rejected)\b/i,
  /\buser (rejected|denied) permission\b/i,
  /\bEACCES\b/,
  /\bEPERM\b/,
  /\bnot authori[sz]ed\b/i,
  /\baccess denied\b/i,
  /\bAuthError\b/i,
  /\bSecurityError\b/i,
]

/**
 * Control-flow / user-cancellation errors. These are normal interactive
 * outcomes, not code defects, regardless of where they were thrown.
 */
const CONTROL_FLOW_PATTERNS: RegExp[] = [
  /\bMessageAbortedError\b/i,
  /\bAbortError\b/i,
  /\b(InterruptedError|InterruptError)\b/i,
  /\boperation was aborted\b/i,
  /\baborted by (the )?user\b/i,
  /\brequest (was )?cancell?ed\b/i,
  /\bToolInvalidArgumentsError\b/i,
  /\bInvalidArgumentsError\b/i,
  /\boldString\b/i,
]

/** Ordinary operational text that must never be mistaken for a code defect. */
const EXPECTED_OPERATIONAL_PATTERNS: RegExp[] = [
  /\bFile not found\b/i,
  /\bCould not find\b/i,
  /\bNo such file or directory\b/i,
  /\bnot found in the file\b/i,
  /\bpermission to use this (specific )?tool call\b/i,
]

const NETWORK_PATTERNS: RegExp[] = [
  /\bECONNREFUSED\b/,
  /\bECONNRESET\b/,
  /\bENOTFOUND\b/,
  /\bEAI_AGAIN\b/,
  /\bETIMEDOUT\b/,
  /\bENETUNREACH\b/,
  /\bEHOSTUNREACH\b/,
  /\bEPIPE\b/,
  /\bsocket hang up\b/i,
  /\bfetch failed\b/i,
  /\bnetwork (error|unreachable|is unreachable)\b/i,
  /\bTARGET_UNREACHABLE\b/,
  /\bDNS_RESOLUTION_FAILED\b/,
  /\bgetaddrinfo\b/i,
  /\ball probes failed with connection errors\b/i,
  /\bSSL[ _-]?(handshake|connect)/i,
  /\bcertificate\b.*\b(expired|invalid)\b/i,
]

const TRANSIENT_PATTERNS: RegExp[] = [
  /\brate[ -]?limit(ed|ing)?\b/i,
  /\btoo many requests\b/i,
  /\b429\b/,
  /\b503\b/,
  /\bservice unavailable\b/i,
  /\btemporarily unavailable\b/i,
  /\btry again later\b/i,
  /\bconnection reset\b/i,
  /\bbroken pipe\b/i,
  /\boverloaded\b/i,
  /\bthrottl(ed|ing)\b/i,
  /\bcontext[_ ]length[_ ]exceeded\b/i,
  /\bcontext overflow\b/i,
]

const EXTERNAL_TARGET_PATTERNS: RegExp[] = [
  /\bHTTP (4\d\d|5\d\d)\b/,
  /\bstatus code (4\d\d|5\d\d)\b/i,
  /\bunexpected (status|response) (code )?\d{3}\b/i,
  /\btarget (returned|responded with)\b/i,
  /\bFORM_NOT_FOUND\b/,
  /\bNO_CREDENTIALS\b/,
  /\bEMAIL_EXISTS\b/,
  /\bTARGET_UNREACHABLE\b/,
]

const CONFIG_PATTERNS: RegExp[] = [
  /\bConfig(Write|Parse|Validation)Error\b/i,
  /\bCONFIG_(NOT_FOUND|VALIDATION_FAILED|PARSE_ERROR)\b/,
  /\bInvalidConfiguration\b/i,
  /\bmissing (required )?config(uration)?\b/i,
  /\bconfig(uration)? (file )?(not found|invalid)\b/i,
  /\bunknown (model|provider|tool)\b/i,
  /\bSkill(NotFound|Integrity|VersionMismatch|Prerequisite|LibraryUnavailable)Error\b/i,
]

const ENVIRONMENT_PATTERNS: RegExp[] = [
  /\bENOSPC\b/,
  /\bEMFILE\b/,
  /\bENFILE\b/,
  /\bENOMEM\b/,
  /\bout of memory\b/i,
  /\bno space left\b/i,
  /\bdisk full\b/i,
  /\bKeyNotFoundError\b/,
  /\bEncryptionError\b/,
  /\bUnsupportedPlatformError\b/,
  /\bworker crashed\b/i,
  /\bWorkerCrashedError\b/i,
  /\bENOENT\b/,
  /\bcommand not found\b/i,
  /\bnot installed\b/i,
  /\bmissing binary\b/i,
]

const THIRD_PARTY_PATTERNS: RegExp[] = [
  /\bAPIError\b/,
  /\bProvider(HeaderTimeout|ResponseStream)Error\b/,
  /\bLLMUnavailableError\b/,
  /\bMCPTransportError\b/,
  /\bOpencodeServerError\b/,
  /\bprovider (error|unavailable)\b/i,
  /\bopenai\b|\banthropic\b|\bfreepi\b/i,
  /\bplaywright\b.*\b(timeout|error)\b/i,
]

/** Error types that specifically mean a coding defect in JS/TS code. */
const DEFECT_ERROR_NAMES = new Set([
  "TypeError",
  "ReferenceError",
  "RangeError",
  "SyntaxError",
  "EvalError",
  "URIError",
  "AssertionError",
  "InvalidStateError",
  "AggregateError",
])

const DEFECT_MESSAGE_PATTERNS: RegExp[] = [
  /\bis not a function\b/i,
  /\bis not iterable\b/i,
  /\bcannot read propert(y|ies) of (undefined|null)\b/i,
  /\bundefined is not an object\b/i,
  /\bCannot destructure property\b/i,
  /\bInvalid state transition\b/i,
  /\bassertion (failed|error)\b/i,
  /\bunexpected (null|undefined)\b/i,
  /\bInvariant (violation|failed)\b/i,
  /\bmissing required (field|property|argument)\b/i,
  /\bInternalArgusError\b/i,
]

const ARGUS_SOURCE_FRAME = /(?:Argus-Tui[\\/])?packages[\\/]opencode[\\/]src[\\/]|(?:^|[\s(])(?:src[\\/]argus[\\/]|src[\\/]session[\\/]|src[\\/]tool[\\/]|src[\\/]background[\\/])/

function messageOf(error: unknown): string {
  if (error instanceof Error) return error.message ?? ""
  if (typeof error === "string") return error
  if (error === null || error === undefined) return ""
  try {
    if (typeof error === "object" && "message" in (error as Record<string, unknown>)) {
      return String((error as Record<string, unknown>).message ?? "")
    }
    return String(error)
  } catch {
    return ""
  }
}

function nameOf(error: unknown): string {
  if (error instanceof Error && error.name) return error.name
  if (error && typeof error === "object" && "name" in (error as Record<string, unknown>)) {
    const name = (error as Record<string, unknown>).name
    if (typeof name === "string" && name.length > 0) return name
  }
  if (typeof error === "string") return "Error"
  return typeof error
}

function stackOf(error: unknown, fallback?: string): string {
  if (error instanceof Error && error.stack) return error.stack
  if (error && typeof error === "object" && "stack" in (error as Record<string, unknown>)) {
    const stack = (error as Record<string, unknown>).stack
    if (typeof stack === "string") return stack
  }
  return fallback ?? ""
}

function matches(patterns: RegExp[], text: string): boolean {
  return patterns.some((pattern) => pattern.test(text))
}

/**
 * Classify a captured error. `errorType` + `message` + `stack` are matched in
 * that order; exclusions win over the generic defect signal.
 */
export function classifyFailure(input: { errorType?: string; message?: string; stack?: string }): FailureClassification {
  const errorType = input.errorType ?? "Error"
  const message = input.message ?? ""
  const stack = input.stack ?? ""
  const haystack = `${errorType} ${message}`

  // 1. Expected policy denials and permission failures are never code defects.
  if (matches(POLICY_DENIAL_PATTERNS, haystack)) {
    return { category: "policy_denial", isArgusDefect: false, reason: "expected engagement policy denial" }
  }
  if (matches(PERMISSION_PATTERNS, haystack)) {
    return { category: "permission", isArgusDefect: false, reason: "permission/authorization failure" }
  }
  if (matches(CONTROL_FLOW_PATTERNS, haystack)) {
    return { category: "policy_denial", isArgusDefect: false, reason: "control-flow/cancellation outcome, not a defect" }
  }
  // 2. Environmental limitations.
  if (matches(ENVIRONMENT_PATTERNS, haystack)) {
    return { category: "environment", isArgusDefect: false, reason: "environmental limitation or missing resource" }
  }
  // 3. Network / connectivity.
  if (matches(NETWORK_PATTERNS, haystack)) {
    return { category: "network", isArgusDefect: false, reason: "network or connectivity failure" }
  }
  // 4. Configuration.
  if (matches(CONFIG_PATTERNS, haystack)) {
    return { category: "config", isArgusDefect: false, reason: "configuration problem" }
  }
  // 5. Transient / rate-limit / already-handled.
  if (matches(TRANSIENT_PATTERNS, haystack)) {
    return { category: "transient", isArgusDefect: false, reason: "transient failure handled by existing recovery" }
  }
  // 6. External target behaviour.
  if (matches(EXTERNAL_TARGET_PATTERNS, haystack)) {
    return { category: "external_target", isArgusDefect: false, reason: "external target failure or expected absence" }
  }
  // 7. Third-party (provider / SDK / MCP transport).
  if (matches(THIRD_PARTY_PATTERNS, haystack)) {
    return { category: "third_party", isArgusDefect: false, reason: "third-party tool or provider failure" }
  }
  // 7b. Expected operational errors (missing files, input mismatches).
  if (matches(EXPECTED_OPERATIONAL_PATTERNS, haystack)) {
    return { category: "unknown", isArgusDefect: false, reason: "expected operational error, not a code defect" }
  }

  // 8. Genuine code-defect signals.
  const typeIsDefect = DEFECT_ERROR_NAMES.has(errorType)
  const messageIsDefect = matches(DEFECT_MESSAGE_PATTERNS, message)
  const frames = stack.split("\n").filter((line) => /^\s+at\s|@/.test(line) || /:\d+:\d+/.test(line))
  const argusFrame = frames.find((line) => ARGUS_SOURCE_FRAME.test(line))
  const onlyThirdPartyFrames = frames.length > 0 && !argusFrame && frames.every((line) => /node_modules/.test(line))

  if (onlyThirdPartyFrames) {
    return { category: "third_party", isArgusDefect: false, reason: "failure originates only in third-party frames" }
  }
  // A defect requires an explicit defect signal (a JS defect error type or a
  // defect message). An Argus stack frame alone is not enough, because routine
  // operational failures are also thrown from Argus code.
  if (typeIsDefect || messageIsDefect) {
    return {
      category: "internal_defect",
      isArgusDefect: true,
      reason: argusFrame
        ? "runtime defect with Argus source frame"
        : "runtime defect error type/message",
    }
  }
  return { category: "unknown", isArgusDefect: false, reason: "no Argus-side defect signal" }
}

export interface CapturedError {
  errorType: string
  message: string
  stack: string
}

/** Normalize any thrown value into `{errorType, message, stack}`. */
export function captureError(error: unknown): CapturedError {
  if (error instanceof Error) {
    return { errorType: nameOf(error), message: error.message ?? "", stack: stackOf(error) }
  }
  if (typeof error === "string") {
    return { errorType: "Error", message: error, stack: "" }
  }
  if (error && typeof error === "object") {
    return {
      errorType: nameOf(error),
      message: messageOf(error),
      stack: stackOf(error),
    }
  }
  return { errorType: typeof error, message: String(error ?? ""), stack: "" }
}

export function isArgusDefect(category: FailureCategory): boolean {
  return category === "internal_defect"
}

/** true when the error text matches a known external/expected condition. */
export function isExpectedExternalFailure(error: unknown): boolean {
  const captured = captureError(error)
  return !classifyFailure(captured).isArgusDefect
}
