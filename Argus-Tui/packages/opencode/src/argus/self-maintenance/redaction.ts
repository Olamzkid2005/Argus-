/**
 * Redaction for repair diagnostics.
 *
 * Repair events leave the active run and are persisted for later investigation;
 * they must never carry credentials, API keys, session secrets or sensitive
 * target data.
 */

const MAX_TEXT = 4_000
const MAX_STACK = 8_000

const REPLACEMENT = "[REDACTED]"

/** Ordered patterns: credentials first, then structured headers, then secrets. */
const PATTERNS: Array<{ name: string; pattern: RegExp; replace: (match: string, ...groups: string[]) => string }> = [
  // PEM private keys (multiline).
  {
    name: "private_key",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replace: () => REPLACEMENT,
  },
  // Authorization / proxy-authorization headers.
  {
    name: "authorization_header",
    pattern: /(authorization|proxy-authorization)\s*[:=]\s*(?:bearer\s+|basic\s+|token\s+)?([^\s,;"']+)/gi,
    replace: (_m, header) => `${header}: ${REPLACEMENT}`,
  },
  // Cookie / Set-Cookie headers: redact the entire header value.
  {
    name: "cookie_header",
    pattern: /\b((?:set-)?cookie)\s*:\s*([^\r\n]*)/gi,
    replace: (_m, header) => `${header}: ${REPLACEMENT}`,
  },
  // Embedded URL credentials.
  {
    name: "url_userinfo",
    pattern: /([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+)(?::[^/\s@]*)?@/gi,
    replace: (_m, scheme) => `${scheme}${REPLACEMENT}@`,
  },
  // Common provider / platform token prefixes.
  {
    name: "provider_token",
    pattern: /\b(sk-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{20,}|glpat-[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|xai-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9]{12,}|pypi-[A-Za-z0-9_-]{12,}|npm_[A-Za-z0-9]{12,})\b/g,
    replace: () => REPLACEMENT,
  },
  // SSH public key blobs (private keys are handled by the PEM rule above).
  {
    name: "ssh_key_blob",
    pattern: /\b(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-[a-z0-9-]+)\s+AAAA[A-Za-z0-9+/=]{8,}/gi,
    replace: () => REPLACEMENT,
  },
  // AWS presigned URL signature parameter.
  {
    name: "aws_presigned_signature",
    pattern: /\b(X-Amz-Signature)\s*([:=])\s*([^\s,;"'&]+)/gi,
    replace: (_m, key) => `${key}=${REPLACEMENT}`,
  },
  // Session identifier keys in key=value or key: value form.
  {
    name: "session_identifier",
    pattern:
      /\b(PHPSESSID|JSESSIONID|sessionid|session_id|sessid|connect\.sid|laravel_session)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;}&]+)/gi,
    replace: (_m, key) => `${key}=${REPLACEMENT}`,
  },
  // Bare bearer tokens without an Authorization header prefix.
  {
    name: "bare_bearer",
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/g,
    replace: () => `Bearer ${REPLACEMENT}`,
  },
  // JWTs.
  {
    name: "jwt",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replace: () => REPLACEMENT,
  },
  // key=value / key: value assignments for secret-like names.
  {
    name: "secret_assignment",
    pattern:
      /\b([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|pwd|session[_-]?secret|client[_-]?secret|access[_-]?key|private[_-]?key|credential|cookie)[A-Za-z0-9_.-]*)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    replace: (match, key, sep, value) => {
      const bare = value?.replace(/^["']|["']$/g, "")
      if (bare === REPLACEMENT) return match
      return `${key}=${REPLACEMENT}`
    },
  },
  // Environment variable assignments with secret-like names.
  {
    name: "env_secret",
    pattern: /\b([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|COOKIE|CREDENTIAL)[A-Z0-9_]*)=([^\s]+)/g,
    replace: (_m, key) => `${key}=${REPLACEMENT}`,
  },
]

/** Redact secrets from a free-form string and truncate it. */
export function redactSecrets(value: unknown, maxChars: number = MAX_TEXT): string {
  let text = typeof value === "string" ? value : value === undefined || value === null ? "" : String(value)
  for (const { pattern, replace } of PATTERNS) {
    pattern.lastIndex = 0
    text = text.replace(pattern, replace as (substring: string, ...args: any[]) => string)
  }
  if (text.length > maxChars) text = `${text.slice(0, maxChars)}…[truncated]`
  return text
}

/** Redact every string in a (possibly nested) metadata object. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 4) return "[truncated]"
  if (typeof value === "string") return redactSecrets(value, 1_000)
  if (typeof value === "number" || typeof value === "boolean" || value === null) return value
  if (value === undefined) return undefined
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => redactValue(item, depth + 1))
  if (typeof value === "object") {
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>).slice(0, 50)) {
      // Secret-named keys keep their name but never their value.
      if (
        /(key|secret|token|password|credential|cookie|phpsessid|jsessionid|session_?id|sessid|connect\.sid|laravel_session)/i.test(key) &&
        typeof item === "string"
      ) {
        out[key] = REPLACEMENT
        continue
      }
      out[key] = redactValue(item, depth + 1)
    }
    return out
  }
  return undefined
}

export function redactStack(stack: unknown): string {
  const text = redactSecrets(stack, MAX_STACK)
  return text
}

/** Extract a redacted single-line location (`file:line:col`) from a stack. */
export function firstSourceLocation(stack: string): string | undefined {
  if (!stack) return undefined
  const answerFrames = stack.split("\n").filter((line) => /[\\/]src[\\/]|Argus-Tui[\\/]/.test(line))
  const line = answerFrames[0] ?? stack.split("\n")[0]
  if (!line) return undefined
  const match = line.match(/([^\s()]+:\d+:\d+)/)
  return match?.[1]
}
