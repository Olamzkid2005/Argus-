/**
 * The TypeScript half of the canonical V2 policy identity.
 *
 * The supervisor, slot manager, proxy, launch descriptor, attestation, live
 * response, evidence journal and this driver must all bind authorization to
 * the same digest. This is the same material and the same normalization as
 * `runtime.browser_egress.policy_identity`: engagement, normalized mode,
 * canonical allowed/blocked entries (order-insensitive, lowercased, trailing
 * dots removed, URL hosts/ports normalized) and the canonical UTC expiry.
 *
 * The driver uses it to check that the supervisor it spawned really bound the
 * policy the driver resolved, instead of trusting a self-consistent echo.
 */

import { createHash } from "node:crypto"

//: The WHATWG URL parser renders an IPv4-mapped IPv6 literal in hex
//: (``::ffff:7f00:1``). ``ipaddress`` in the Python supervisor, which makes
//: the actual authorization decision, renders the same address dotted
//: (``::ffff:127.0.0.1``). Left alone the two spellings hash differently, so
//: the driver would reject a supervisor that bound the very policy it asked
//: for. Fold the parser's form back to the supervisor's form.
function dottedIpv4Mapped(host: string): string {
  const match = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host)
  if (!match) return host
  const high = Number.parseInt(match[1], 16)
  const low = Number.parseInt(match[2], 16)
  return `::ffff:${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`
}

function normalizeHost(host: string): string {
  let text = host.trim().replace(/\.$/, "").toLowerCase()
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1)
  try {
    // IDNA/punycode and IPv6 canonical form come from the URL parser.
    return dottedIpv4Mapped(
      new URL(`http://${text.includes(":") ? `[${text}]` : text}/`).hostname.replace(
        /^\[|\]$/g,
        "",
      ),
    )
  } catch {
    return text
  }
}

function canonicalEntry(value: string): string {
  const text = value.trim().toLowerCase()
  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/.exec(text)
  if (schemeMatch) {
    const [, scheme, rawAuthority, rawPath, rawQuery] = schemeMatch
    const authority = rawAuthority.includes("@")
      ? rawAuthority.slice(rawAuthority.lastIndexOf("@") + 1)
      : rawAuthority
    const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority)
    const hostPort = bracketed
      ? { host: bracketed[1], port: bracketed[2] ?? "" }
      : (() => {
          const split = authority.lastIndexOf(":")
          if (split > 0 && /^\d+$/.test(authority.slice(split + 1))) {
            return { host: authority.slice(0, split), port: authority.slice(split + 1) }
          }
          return { host: authority, port: "" }
        })()
    const host = normalizeHost(hostPort.host)
    const hostText = host.includes(":") ? `[${host}]` : host
    const port = hostPort.port ? `:${hostPort.port}` : ""
    const path = rawPath === "/" ? "/" : (rawPath || "").replace(/\.$/, "")
    const query = rawQuery ? `?${rawQuery}` : ""
    return `${scheme}://${hostText}${port}${path}${query}`
  }
  if (text.startsWith("[")) {
    const close = text.indexOf("]")
    if (close !== -1) {
      const host = normalizeHost(text.slice(0, close + 1))
      const rest = text.slice(close + 1)
      const port = /^:(\d+)$/.exec(rest)?.[1] ?? ""
      const hostText = host.includes(":") ? `[${host}]` : host
      return port ? `${hostText}:${port}` : hostText
    }
  }
  const lastColon = text.lastIndexOf(":")
  if (lastColon > 0 && /^\d+$/.test(text.slice(lastColon + 1)) && !text.slice(0, lastColon).includes(":")) {
    return `${text.slice(0, lastColon).replace(/\.$/, "")}:${text.slice(lastColon + 1)}`
  }
  if ((text.match(/:/g) ?? []).length > 1) return normalizeHost(text)
  return text.replace(/\.$/, "")
}

function canonicalList(entries: readonly string[] | null | undefined): string[] {
  const values = new Set<string>()
  for (const entry of entries ?? []) {
    const text = String(entry).trim()
    if (text) values.add(canonicalEntry(text))
  }
  return [...values].sort()
}

function canonicalExpiry(value: string | null | undefined): string {
  const text = String(value ?? "").trim()
  if (!text) return ""
  const parsed = Date.parse(text)
  if (!Number.isFinite(parsed)) return text
  return new Date(parsed).toISOString()
}

export function policyIdentity(
  engagementId: string,
  mode: string | null | undefined,
  allowedTargets: readonly string[] | null | undefined,
  blockedTargets: readonly string[] | null | undefined,
  expiresAt: string | null | undefined,
): string {
  let normalizedMode = String(mode ?? "allowlist").trim().toLowerCase() || "allowlist"
  if (normalizedMode === "enforce" || normalizedMode === "deny_by_default") {
    normalizedMode = "allowlist"
  }
  // Key order is deliberate: it is the sorted order Python's json.dumps uses.
  const material = JSON.stringify({
    allowed: canonicalList(allowedTargets),
    blocked: canonicalList(blockedTargets),
    engagement_id: String(engagementId ?? "").trim(),
    expires_at: canonicalExpiry(expiresAt),
    mode: normalizedMode,
    v: 2,
  })
  return createHash("sha256").update(material, "utf8").digest("hex")
}
