/**
 * Secret redaction for persisted and emitted text.
 *
 * Argus keeps the values it needs in memory while a tool executes, but the
 * session database, tool-output files, export bundles and diagnostic logs are
 * long-lived artifacts. Everything written to those boundaries passes through
 * this module first.
 *
 * The replacement markers are stable and idempotent: running the sanitizer
 * twice produces the same text, so a value cannot leak because it was redacted
 * at one boundary and then serialized again at another.
 */
export * as Redaction from "./redaction"

export const PLACEHOLDER = "__REDACTED__"

/**
 * Argus session references (`ses_` + the 26-character Identifier tail) are
 * internal routing identifiers, not credentials. Persisted session parts carry
 * them in tool metadata (for example a Task tool's `sessionId` for its child
 * session), and redacting them breaks the UI that opens a subagent session.
 * Only the exact internal shape is preserved; env-style SESSION_ID values are
 * still redacted.
 */
const INTERNAL_SESSION_REFERENCE = /^ses_[0-9A-Za-z]{26}$/
const SESSION_REFERENCE_KEY = /^(?:[Pp]arent)?[Ss]ession(?:Id|ID|_id)$/

export function isInternalSessionReference(key: string, value: unknown): boolean {
  return typeof value === "string" && INTERNAL_SESSION_REFERENCE.test(value) && SESSION_REFERENCE_KEY.test(key)
}

function scalarText(value: string): string {
  if (value.length >= 2) {
    const first = value[0]
    const last = value[value.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) return value.slice(1, -1)
  }
  return value
}

/** Credential categories, used by redaction and by the historical audit scan. */
export type SecretKind =
  | "private-key"
  | "authorization"
  | "auth-header"
  | "cookie"
  | "jwt"
  | "api-key"
  | "credential-assignment"
  | "query-credential"
  | "connection-string"
  | "url-credential"
  | "bearer"
  | "structured-credential"
  | "share-url"

type Rule = {
  kind: SecretKind
  pattern: RegExp
  replacement: string | ((match: string, ...groups: string[]) => string)
}

function maskCookiePairs(value: string) {
  return value.replace(/(^|;\s*)([^=;\s]+)=([^\s;]*)/g, (_match, lead: string, name: string) => {
    return `${lead}${name}=${PLACEHOLDER}`
  })
}

function keyFromMember(prefix: string) {
  const raw = prefix.replace(/\s*:\s*$/, "").trim()
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    return raw.slice(1, -1).replace(/\\(["'\\])/g, "$1")
  }
  return raw
}

// Header-shaped assignments are already handled by the dedicated header rules;
// re-applying the generic assignment rule would rewrite the scheme word
// (`Bearer`) or the first cookie pair instead of the whole header value.
const HEADER_KEYS = new Set(["authorization", "proxyauthorization", "cookie", "setcookie"])

function maskValue(value: string) {
  if (value.startsWith('"')) return `"${PLACEHOLDER}"`
  if (value.startsWith("'")) return `'${PLACEHOLDER}'`
  return PLACEHOLDER
}

// Order matters: specific credential shapes run before the generic ones so the
// diagnostic placeholder names the right category.
const RULES: ReadonlyArray<Rule> = [
  {
    kind: "private-key",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/gi,
    replacement: "__REDACTED_PRIVATE_KEY__",
  },
  // JSON-shaped content: mask the value of a credential-named member while
  // keeping the member name and the surrounding document intact. This catches
  // payloads captured as text (API/tool responses, log extras, truncation files)
  // where the structure was serialized before redaction could see it.
  {
    kind: "structured-credential",
    pattern: /((?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,{}\[\]\s]+)/g,
    replacement: (match, prefix, value) => {
      const key = keyFromMember(prefix)
      if (!isSensitiveKey(key)) return match
      if (isInternalSessionReference(key, scalarText(value))) return match
      return prefix + maskValue(value)
    },
  },
  // Access-bearing share links: the slug is a read capability; keep the origin
  // and path visible but never persist or log the token itself.
  {
    kind: "share-url",
    pattern: /\b(https?:\/\/[^\s/"']+\/(?:share|s)\/)[A-Za-z0-9_-]+/g,
    replacement: "$1__REDACTED_SHARE_TOKEN__",
  },
  {
    kind: "authorization",
    pattern: /\b((?:Authorization|Proxy-Authorization)\b["']?\s*:\s*["']?)(Bearer|Basic)\s+[^\s"',;}]+/gi,
    replacement: (_match, prefix, scheme) => `${prefix}${scheme} ${PLACEHOLDER}`,
  },
  {
    kind: "authorization",
    pattern:
      /\b((?:Authorization|Proxy-Authorization)\b["']?\s*:\s*["']?)(?!Bearer\b|Basic\b)([A-Za-z][A-Za-z0-9_-]*)\s+[^\s"',;}]+/gi,
    replacement: (_match, prefix, scheme) => `${prefix}${scheme} ${PLACEHOLDER}`,
  },
  {
    kind: "auth-header",
    pattern:
      /\b((?:X-API-Key|X-Api-Key|API-Key|Api-Key|X-Auth-Token|Auth-Token|X-Access-Token|X-CSRF-Token|X-Amz-Security-Token)\b["']?\s*:\s*["']?)[^\s"',;}]+/gi,
    replacement: (_match, prefix) => prefix + PLACEHOLDER,
  },
  {
    kind: "cookie",
    pattern: /\b((?:Set-Cookie|Cookie)\b["']?\s*:\s*["']?)([^\r\n"']+)/gi,
    replacement: (_match, prefix, value) => prefix + maskCookiePairs(value),
  },
  {
    kind: "jwt",
    pattern: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?\b/g,
    replacement: "__REDACTED_JWT__",
  },
  // Provider credential shapes recognized by their prefix alone.
  {
    kind: "api-key",
    pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/g,
    replacement: "__REDACTED_API_KEY__",
  },
  { kind: "api-key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_API_KEY__" },
  { kind: "api-key", pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_API_KEY__" },
  {
    kind: "api-key",
    pattern: /\b(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    replacement: "__REDACTED_API_KEY__",
  },
  { kind: "api-key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: "__REDACTED_API_KEY__" },
  { kind: "api-key", pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: "__REDACTED_AWS_KEY__" },
  { kind: "api-key", pattern: /\bASIA[0-9A-Z]{16}\b/g, replacement: "__REDACTED_AWS_KEY__" },
  {
    kind: "api-key",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
    replacement: "__REDACTED_GITHUB_TOKEN__",
  },
  {
    kind: "api-key",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: "__REDACTED_GITHUB_TOKEN__",
  },
  { kind: "api-key", pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_TOKEN__" },
  { kind: "api-key", pattern: /\bnpm_[A-Za-z0-9]{36}\b/g, replacement: "__REDACTED_TOKEN__" },
  { kind: "api-key", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: "__REDACTED_TOKEN__" },
  {
    kind: "api-key",
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    replacement: "__REDACTED_API_KEY__",
  },
  { kind: "api-key", pattern: /\bya29\.[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_TOKEN__" },
  // "name=value" credentials in environment/config output, free text and CLI
  // args. The key is classified with the same normalized rules as structured
  // payloads (`isSensitiveKey`), so DB_PASS, SMTP_PASS, PRIVATE_KEY and
  // SESSION_ID behave like password/token keys. The name, separator and quote
  // style are preserved so findings keep their parameter names.
  {
    kind: "credential-assignment",
    pattern: /\b(([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"'&,;)}\]]+)/g,
    replacement: (match, prefix, name, value) => {
      if (HEADER_KEYS.has(name.toLowerCase().replace(/[^a-z0-9]/g, ""))) return match
      if (!isSensitiveKey(name)) return match
      if (isInternalSessionReference(name, scalarText(value))) return match
      return prefix + maskValue(value)
    },
  },
  // Credentials carried in URL query parameters. Reserved-ish non-secret names
  // (`page`, `sort`, `limit`, `code`, `auth`) are deliberately absent so
  // ordinary endpoints stay readable in findings.
  {
    kind: "query-credential",
    pattern:
      /([?&](?:access_token|refresh_token|id_token|auth_token|session_token|api_key|apikey|api-key|token|password|passwd|pwd|secret|client_secret|signature|sig|session|sessionid|sid|PHPSESSID|JSESSIONID)=)[^&\s"'#]*/gi,
    replacement: (_match, prefix) => prefix + PLACEHOLDER,
  },
  {
    kind: "connection-string",
    pattern:
      /\b((?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|smtps?|ftps?|ldaps?|mssql|sqlserver|oracle|clickhouse|couchdb)):\/\/[^\s@/]+@/gi,
    replacement: (_match, prefix) => `${prefix}://__REDACTED_CREDS__@`,
  },
  {
    kind: "url-credential",
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s@/]+@/gi,
    replacement: (_match, prefix) => `${prefix}__REDACTED_CREDS__@`,
  },
  {
    kind: "bearer",
    pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: "Bearer " + PLACEHOLDER,
  },
]

function applyRule(rule: Rule, text: string) {
  if (typeof rule.replacement === "string") return text.replace(rule.pattern, rule.replacement)
  return text.replace(rule.pattern, rule.replacement)
}

function applyRules(text: string) {
  let next = text
  for (const rule of RULES) next = applyRule(rule, next)
  return next
}

/**
 * Redact credentials from a single string. Structure, key names, status codes,
 * paths, timestamps and other non-sensitive text are preserved.
 */
export function redactText(input: string): string {
  if (!input) return input
  return applyRules(input)
}

/**
 * List the credential categories present in a string without returning any
 * value. Used by the operator audit for historical session data.
 */
export function detectSecrets(input: string): SecretKind[] {
  if (!input) return []
  const found = new Set<SecretKind>()
  // A rule "fires" only when it actually changes the text; a key-aware rule
  // matches every JSON member, so `.test()` alone would produce false positives.
  for (const rule of RULES) if (applyRule(rule, input) !== input) found.add(rule.kind)
  return [...found]
}

// Key names whose value is a credential regardless of its shape. Keys are
// normalized so `api_key`, `apiKey`, `x-api-key` and `X-Api-Key` all match.
const SENSITIVE_KEYS = new Set([
  "authorization",
  "proxyauthorization",
  "cookie",
  "setcookie",
  "password",
  "passwd",
  "pwd",
  "passphrase",
  "secret",
  "secretkey",
  "clientsecret",
  "apikey",
  "xapikey",
  "apikeytoken",
  "token",
  "authtoken",
  "xauthtoken",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "sessiontoken",
  "sessioncookie",
  "privatekey",
  "privatekeys",
  "credentials",
  "credential",
  "connectionstring",
  "databaseurl",
  "dburl",
  "dbpass",
  "pgpassword",
  "smtppass",
  "accesskey",
  "awsaccesskeyid",
  "awssecretaccesskey",
  "secretaccesskey",
  "awssessiontoken",
  "smtpcredentials",
  "smtppassword",
])

// Keys that end with a credential-looking suffix but are ordinary identifiers.
// `compass`/`bypass` must not be treated as passwords, and `token_count` must
// not be treated as a token.
const BENIGN_KEYS = new Set(["pass", "compass", "bypass", "surpass", "underpass", "trespass"])

// Normalized suffix strategy so DB_PASSWORD, MYSQL_ROOT_PASSWORD, API_TOKEN,
// CLIENT_SECRET, PRIVATE_KEY, REFRESH_TOKEN or SESSION_ID are recognized
// without listing every combination. `tokencount`, `userid`, `page` and
// `status` do not end with any of these.
const SENSITIVE_KEY_SUFFIXES = [
  "password",
  "passwd",
  "passphrase",
  "secret",
  "secretkey",
  "token",
  "apikey",
  "accesskey",
  "accesskeyid",
  "privatekey",
  "credential",
  "credentials",
  "sessionid",
  "sessid",
  "pass",
]

const MAX_DEPTH = 64

function isScalar(value: unknown) {
  return value === null || typeof value !== "object"
}

export function isSensitiveKey(key: string): boolean {
  const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, "")
  if (!normalized) return false
  if (SENSITIVE_KEYS.has(normalized)) return true
  if (BENIGN_KEYS.has(normalized)) return false
  return SENSITIVE_KEY_SUFFIXES.some((suffix) => normalized.endsWith(suffix))
}

function redactError(error: Error, depth: number, seen: WeakSet<object>): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: error.name,
    message: redactText(error.message),
  }
  if (error.stack) out.stack = redactText(error.stack)
  if (error.cause !== undefined) out.cause = redactAny(error.cause, depth + 1, seen)
  for (const [key, value] of Object.entries(error)) {
    if (key in out) continue
    out[key] = isSensitiveKey(key) && isScalar(value) ? PLACEHOLDER : redactAny(value, depth + 1, seen)
  }
  return out
}

function redactAny(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (typeof value === "string") return redactText(value)
  if (typeof value !== "object" || value === null) return value
  if (value instanceof Date || value instanceof Uint8Array || value instanceof ArrayBuffer) return value
  if (depth >= MAX_DEPTH) return "[truncated:max-depth]"
  if (seen.has(value)) return "[truncated:circular]"
  seen.add(value)
  try {
    if (Array.isArray(value)) return value.map((item) => redactAny(item, depth + 1, seen))
    if (value instanceof Error) return redactError(value, depth, seen)
    if (value instanceof Map) {
      return new Map(Array.from(value, ([key, item]) => [key, redactAny(item, depth + 1, seen)]))
    }
    if (value instanceof Set) return new Set(Array.from(value, (item) => redactAny(item, depth + 1, seen)))
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value)) {
      out[key] =
      isSensitiveKey(key) && isScalar(item)
        ? isInternalSessionReference(key, item)
          ? item
          : PLACEHOLDER
        : redactAny(item, depth + 1, seen)
    }
    // Preserve JSON-visible fields exposed through toJSON (for example SDK
    // error bodies) without invoking the method on the caller's object.
    if (typeof (value as { toJSON?: unknown }).toJSON === "function") {
      const json = (value as { toJSON: () => unknown }).toJSON()
      if (json !== value) return redactAny(json, depth + 1, seen)
    }
    return out
  } finally {
    seen.delete(value)
  }
}

/**
 * Recursively sanitize a structured payload without mutating the input.
 *
 * Execution keeps the original object; only the copy handed to a persistence
 * boundary is rewritten. Sensitive object keys are masked, and every string is
 * passed through `redactText` so secrets embedded in commands, URLs, headers or
 * error text are caught as well.
 */
export function redactValue<T>(value: T): T {
  return redactAny(value, 0, new WeakSet()) as T
}

/**
 * Safe text redaction for executable tool input shown in a transcript.
 *
 * Tool arguments are commands and code. The general redactor rewrites
 * structured credential values and assignments, which is right for reports but
 * wrong for a heredoc or a script: it turns `"Authorization": token` into
 * `"Authorization": "__REDACTED__"` and the command no longer parses. This
 * function keeps names, schemes, quotes, braces, variables and code structure
 * intact. It masks only high-confidence literal credentials (JWTs, provider
 * keys, private keys, literal tokens after an auth scheme, literal query
 * credentials, and literal connection-string passwords).
 *
 * The goal is a safe display copy, never the value passed to a tool.
 */
export function redactExecutableText(input: string): string {
  if (!input) return input
  let next = input
  const literal = "[A-Za-z0-9._~+/=-]{8,}"
  const safeRules: Rule[] = [
    {
      kind: "private-key",
      pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/gi,
      replacement: "__REDACTED_PRIVATE_KEY__",
    },
    {
      kind: "jwt",
      pattern: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?\b/g,
      replacement: "__REDACTED_JWT__",
    },
    { kind: "api-key", pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_API_KEY__" },
    { kind: "api-key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_API_KEY__" },
    { kind: "api-key", pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g, replacement: "__REDACTED_API_KEY__" },
    { kind: "api-key", pattern: /\b(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: "__REDACTED_API_KEY__" },
    { kind: "api-key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: "__REDACTED_API_KEY__" },
    { kind: "api-key", pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: "__REDACTED_AWS_KEY__" },
    { kind: "api-key", pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, replacement: "__REDACTED_GITHUB_TOKEN__" },
    { kind: "api-key", pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: "__REDACTED_GITHUB_TOKEN__" },
    {
      kind: "authorization",
      pattern: new RegExp(`\\b((?:Authorization|Proxy-Authorization)\\b["']?\\s*:\\s*["']?(?:Bearer|Basic)\\s+)${literal}`, "gi"),
      replacement: (_match, prefix) => `${prefix}__REDACTED__`,
    },
    {
      kind: "authorization",
      pattern: new RegExp(`\\b((?:Authorization|Proxy-Authorization)\\b["']?\\s*:\\s*["']?(?!Bearer\\b|Basic\\b)[A-Za-z][A-Za-z0-9_-]*\\s+)${literal}`, "gi"),
      replacement: (_match, prefix) => `${prefix}__REDACTED__`,
    },
    {
      kind: "auth-header",
      pattern: new RegExp(`\\b((?:X-API-Key|X-Api-Key|API-Key|Api-Key|X-Auth-Token|Auth-Token|X-Access-Token|X-CSRF-Token)\\b["']?\\s*:\\s*["']?)${literal}`, "gi"),
      replacement: (_match, prefix) => prefix + PLACEHOLDER,
    },
    {
      kind: "bearer",
      pattern: new RegExp(`\\bBearer\\s+${literal}`, "gi"),
      replacement: "Bearer " + PLACEHOLDER,
    },
    {
      kind: "query-credential",
      pattern: /([?&](?:access_token|refresh_token|id_token|auth_token|session_token|api_key|apikey|api-key|token|password|passwd|pwd|secret|client_secret|signature|sig|session|sessionid|sid|PHPSESSID|JSESSIONID)=)[A-Za-z0-9._~+/=-]{8,}/gi,
      replacement: (_match, prefix) => prefix + PLACEHOLDER,
    },
    {
      kind: "connection-string",
      pattern: /\b((?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|smtps?|ftps?|ldaps?|mssql|sqlserver|oracle|clickhouse|couchdb)):\/\/([A-Za-z0-9._-]+):([A-Za-z0-9._~+/=-]{8,})@/gi,
      replacement: (_match, prefix) => `${prefix}://__REDACTED_CREDS__@`,
    },
  ]
  for (const rule of safeRules) next = applyRule(rule, next)
  return next
}

function redactToolInputAny(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (typeof value === "string") return redactExecutableText(value)
  if (typeof value !== "object" || value === null) return value
  if (value instanceof Date || value instanceof Uint8Array || value instanceof ArrayBuffer) return value
  if (depth >= MAX_DEPTH) return "[truncated:max-depth]"
  if (seen.has(value)) return "[truncated:circular]"
  seen.add(value)
  try {
    if (Array.isArray(value)) return value.map((item) => redactToolInputAny(item, depth + 1, seen))
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value)) {
      if (
        isSensitiveKey(key) &&
        typeof item === "string" &&
        !isInternalSessionReference(key, item) &&
        item.length >= 8 &&
        !/[{}$`\\\n]/.test(item) &&
        !item.includes(PLACEHOLDER)
      ) {
        out[key] = item.includes(" ") && /^(?:Bearer|Basic)\s+/i.test(item) ? redactExecutableText(item) : PLACEHOLDER
      } else {
        out[key] = redactToolInputAny(item, depth + 1, seen)
      }
    }
    return out
  } finally {
    seen.delete(value)
  }
}

/**
 * Redact a tool argument value for persistence/display without changing the
 * executable input kept in memory. Names, code, heredocs and header names stay
 * intact; secrets are masked only where their value is literal.
 */
export function redactToolInput<T>(value: T): T {
  return redactToolInputAny(value, 0, new WeakSet()) as T
}

/**
 * Redact a process argument vector the way a shell reads it.
 *
 * Structured logging redacts values it is handed, but the session header and
 * the crash report carry `process.argv` verbatim, so `argus --password secret`
 * or `--api-key=sk-...` would otherwise persist a secret in the log. Both
 * `--flag=value` and `--flag value` are handled, and every surviving token
 * still goes through `redactText` so a secret embedded in a URL or a JSON blob
 * is caught too.
 */
export function redactArgv(argv: readonly string[]): string[] {
  const out: string[] = []
  let expectValue = false
  for (const raw of argv) {
    const token = String(raw)
    if (expectValue) {
      out.push(PLACEHOLDER)
      expectValue = false
      continue
    }
    const equals = token.match(/^(--?[^=\s]+)=(.*)$/s)
    if (equals && isSensitiveKey(equals[1]!)) {
      out.push(`${equals[1]}=${PLACEHOLDER}`)
      continue
    }
    if (/^--?[^=\s]+$/.test(token) && isSensitiveKey(token)) {
      out.push(token)
      expectValue = true
      continue
    }
    out.push(redactText(token))
  }
  return out
}
