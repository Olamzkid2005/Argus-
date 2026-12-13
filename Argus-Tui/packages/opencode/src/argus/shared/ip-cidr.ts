/**
 * IPv4/IPv6 CIDR matching for scope entries.
 *
 * Both the TypeScript target validator and the browser scope resolver accept
 * CIDR allowlist entries, and the Python workers already do
 * (`_match_cidr` in `tools/scope_validator.py`). Keeping the comparison here
 * means the two TS layers cannot disagree about an address range.
 */

import { isIP } from "node:net"

function ipv4ToInt(address: string): number {
  return address
    .split(".")
    .reduce((value, part) => ((value << 8) + Number(part)) >>> 0, 0)
}

function ipv6ToBigInt(address: string): bigint | null {
  let text = address
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1)
  if (isIP(text) !== 6) return null
  if (text.includes(".")) {
    // `::ffff:192.0.2.1`: replace the IPv4 tail with its two hex groups.
    const lastColon = text.lastIndexOf(":")
    const tail = text.slice(lastColon + 1)
    if (isIP(tail) !== 4) return null
    const [a, b, c, d] = tail.split(".").map(Number)
    text =
      text.slice(0, lastColon + 1) +
      ((a << 8) | b).toString(16) +
      ":" +
      ((c << 8) | d).toString(16)
  }
  const halves = text.split("::")
  if (halves.length > 2) return null
  const compressed = halves.length === 2
  const left = halves[0] ? halves[0].split(":") : []
  const right = compressed && halves[1] ? halves[1].split(":") : []
  let groups: string[]
  if (compressed) {
    const missing = 8 - left.length - right.length
    if (missing < 1) return null
    groups = [...left, ...Array<string>(missing).fill("0"), ...right]
  } else {
    groups = left
  }
  if (groups.length !== 8) return null
  let value = 0n
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null
    value = (value << 16n) | BigInt(parseInt(group, 16))
  }
  return value
}

/** Whether `host` is inside the CIDR `entry`; non-CIDR entries are false. */
export function cidrMatches(entry: string, host: string): boolean {
  const slash = entry.lastIndexOf("/")
  if (slash === -1) return false
  const network = entry.slice(0, slash).trim()
  const bitsText = entry.slice(slash + 1).trim()
  if (!/^\d+$/.test(bitsText)) return false
  const bits = Number(bitsText)
  const hostText = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host
  if (isIP(network) === 4 && isIP(hostText) === 4) {
    if (bits > 32) return false
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
    return (ipv4ToInt(hostText) & mask) === (ipv4ToInt(network) & mask)
  }
  if (isIP(network) === 6 && isIP(hostText) === 6) {
    if (bits > 128) return false
    const net = ipv6ToBigInt(network)
    const addr = ipv6ToBigInt(hostText)
    if (net === null || addr === null) return false
    if (bits === 0) return true
    const shift = BigInt(128 - bits)
    return (addr >> shift) === (net >> shift)
  }
  return false
}
