/**
 * Browser egress attestation — the only thing that may claim ENFORCED.
 *
 * `ARGUS_STRICT_EGRESS` *requests* strict mode. Nothing in the environment can
 * prove that a boundary exists: an operator who wants enforcement must produce
 * a live attestation from the Argus browser supervisor, and every field in it
 * is re-checked here at runtime. An environment variable (including the old
 * `ARGUS_BROWSER_EGRESS_ENFORCED=1`) is deliberately not consulted anywhere in
 * this module.
 *
 * The checks map one-to-one to the conditions in the boundary design:
 *   journal          durable egress journal accepted a record at launch;
 *   os_boundary      a confined child could not open a direct socket;
 *   browser_started  the Argus-managed Chromium process is running;
 *   proxy_alive      the attested proxy is still listening for this session;
 *   proxy_traffic    the browser's traffic actually traversed that proxy;
 *   identity         run, engagement, slot, proxy and policy all agree;
 *   policy_active    the authorization window is still open;
 *   attested         all of the above held at the same time.
 */

/** The prepared boundary from the supervisor. Not proof of enforcement. */
export interface BrowserEgressLaunch {
  version: 2
  run_id: string
  engagement_id: string
  scope_fingerprint: string
  proxy_url: string
  proxy_attest_url: string
  proxy_finalize_url: string
  proxy_token: string
  profile_dir: string
  executable_path: string
  identity_path: string
  injected_args: string[]
  seatbelt_profile_path: string
  seatbelt_profile_sha256: string
  browser_path: string
  platform: string
  mechanism: string
  checks: Record<string, boolean>
  canary_nonce: string
  created_at: string
  expires_at: string
  journal_backend: string
  journal_path: string
  /** Mandatory V2 identity. A missing value means no V2 boundary. */
  slot_id: string
  proxy_instance_id: string
  policy_version: string
  policy_expires_at: string
  network_backend: string
  proxy_socket_path: string
  /**
   * What the boundary actually proved: `network+renderer` or `network-only`.
   * Never upgraded by this module — see `browserBoundaryEnforced`.
   */
  boundary_class?: string
}

export interface BrowserEgressAttestation {
  version: 2
  run_id: string
  engagement_id: string
  scope_fingerprint: string
  proxy_url: string
  proxy_attest_url: string
  /** Only present on launch descriptors; validated when the record carries it. */
  proxy_finalize_url?: string
  proxy_token: string
  profile_dir: string
  executable_path: string
  launch_args: string[]
  seatbelt_profile_path: string
  seatbelt_profile_sha256: string
  browser_path: string
  platform: string
  mechanism: string
  checks: Record<string, boolean>
  canary_nonce: string
  created_at: string
  expires_at: string
  journal_backend: string
  journal_path: string
  cdp_url: string
  browser_pid: number
  /** The managed browser's argv as read from the OS at attestation time. */
  observed_command_line: string
  /** Mandatory V2 identity, re-checked against the live proxy. */
  slot_id: string
  proxy_instance_id: string
  policy_version: string
  policy_expires_at: string
  network_backend: string
  /**
   * What this attestation proved. Only `network+renderer` isolates the
   * renderer; `network-only` (a Linux network namespace) contains egress but
   * does not contain a compromised renderer, so it is never ENFORCED.
   */
  boundary_class?: string
}

import { readFile } from "node:fs/promises"
import { execFile } from "node:child_process"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

function runCommand(
  command: string,
  args: string[],
): Promise<{ stdout: string; stderr: string }> {
  return execFileAsync(command, args, { timeout: 5000 }) as Promise<{
    stdout: string
    stderr: string
  }>
}

export class BrowserEgressAttestationError extends Error {
  readonly reason: string

  constructor(reason: string) {
    super(`Browser egress is not enforced: ${reason}`)
    this.name = "BrowserEgressAttestationError"
    this.reason = reason
  }
}

/**
 * Loopback-only HTTP endpoint: plain http, the 127.0.0.1 literal, an explicit
 * port. A path is allowed (the attest endpoints have one), but no userinfo, no
 * other host, no `localhost` and no TLS — anything else is not the Argus proxy.
 */
const LOOPBACK = /^http:\/\/127\.0\.0\.1:\d+(?:[/?#][^\s]*)?$/

/** Loopback-only HTTP endpoint. Anything else is not the Argus proxy. */
export function isLoopbackUrl(value: string): boolean {
  return typeof value === "string" && LOOPBACK.test(value)
}

/** The only boundary class that isolates the renderer from the network stack. */
const RENDERER_BOUNDARY = "network+renderer"
/** A valid class that contains egress but *not* a compromised renderer. */
const NETWORK_ONLY_BOUNDARY = "network-only"
const KNOWN_BOUNDARY_CLASSES: ReadonlySet<string> = new Set([
  RENDERER_BOUNDARY,
  NETWORK_ONLY_BOUNDARY,
])

/**
 * Facts that must hold both at launch and on every live re-verification.
 *
 * `attested` is the supervisor's own summary; the rest are the facts it
 * summarizes, so a supervisor that reported `attested: true` while another
 * check was false (or that dropped a key entirely) cannot pass.
 */
const REQUIRED_CHECKS = [
  "attested",
  "policy_active",
  "journal",
  "os_boundary",
  "browser_started",
  "proxy_alive",
  "proxy_traffic",
  "identity",
] as const

function allChecksPass(checks: Record<string, boolean> | undefined | null): boolean {
  if (!checks || typeof checks !== "object") return false
  return REQUIRED_CHECKS.every((name) => checks[name] === true)
}

function expired(attestation: BrowserEgressAttestation, now = Date.now()): boolean {
  const expires = Date.parse(attestation.expires_at)
  return !Number.isFinite(expires) || expires <= now
}

/**
 * Whether this attestation claims, and is shaped like, a verified boundary.
 *
 * This is the static half; `verifyBrowserEgress` performs the live checks
 * (process command line and the proxy's own attestation endpoint) before an
 * engine may execute a navigation.
 */
export interface BoundaryOptions {
  /**
   * Explicit non-production test opt-in for a Linux network-only boundary.
   * The network path is confined but the renderer/filesystem is not, so this
   * never becomes the default and is refused under NODE_ENV=production.
   */
  allowNetworkOnly?: boolean
}

export function browserBoundaryEnforced(
  attestation: BrowserEgressAttestation | null | undefined,
  now = Date.now(),
  options: BoundaryOptions = {},
): boolean {
  if (!attestation) return false
  if (attestation.version !== 2) return false
  // Every V2 identity field is mandatory. A legacy or partial attestation
  // cannot be upgraded by supplying some fields: all of them must be present.
  for (const value of [
    attestation.engagement_id,
    attestation.run_id,
    attestation.scope_fingerprint,
    attestation.slot_id,
    attestation.proxy_instance_id,
    attestation.policy_version,
    attestation.canary_nonce,
  ]) {
    if (typeof value !== "string" || value.trim() === "") return false
  }
  // An empty policy window means "no expiry configured" and is legitimate; a
  // missing field is a record that cannot be trusted to have one at all.
  if (typeof attestation.policy_expires_at !== "string") return false
  const platform = (attestation.platform ?? "").toLowerCase()
  // Linux is accepted only with the network-namespace backend. A Linux
  // attestation that claims anything else did not prove a boundary.
  const linuxNamespace = platform === "linux" && attestation.network_backend === "netns"
  if (platform !== "darwin" && !linuxNamespace) return false
  if (!attestation.mechanism) return false
  if (!allChecksPass(attestation.checks)) return false
  // The boundary class states what was actually proved. Both known classes
  // describe a real boundary, but only a renderer-isolating one may back an
  // ENFORCED claim: a Linux network namespace (`network-only`) still allows a
  // compromised renderer to talk to everything inside the namespace, so it is
  // deliberately refused here and left to the non-production opt-in path.
  // A missing class is *not* treated as legacy darwin: without it there is no
  // claim to verify.
  if (typeof attestation.boundary_class !== "string") return false
  if (!KNOWN_BOUNDARY_CLASSES.has(attestation.boundary_class)) return false
  const networkOnlyAllowed =
    options.allowNetworkOnly === true &&
    attestation.boundary_class === NETWORK_ONLY_BOUNDARY &&
    linuxNamespace &&
    process.env.NODE_ENV !== "production"
  if (attestation.boundary_class !== RENDERER_BOUNDARY && !networkOnlyAllowed) return false
  if (!attestation.profile_dir || !attestation.seatbelt_profile_sha256) return false
  if (!isLoopbackUrl(attestation.proxy_url)) return false
  // Only the loopback proxy may be asked to attest. A record that points
  // anywhere else would make this module fetch an attacker-chosen endpoint.
  if (!isLoopbackUrl(attestation.proxy_attest_url)) return false
  if (
    typeof attestation.proxy_finalize_url === "string" &&
    attestation.proxy_finalize_url !== "" &&
    !isLoopbackUrl(attestation.proxy_finalize_url)
  ) {
    return false
  }
  if (!Number.isInteger(attestation.browser_pid) || attestation.browser_pid <= 0) return false
  if (!attestation.canary_nonce) return false
  if (expired(attestation, now)) return false
  // An authorization window that has closed authorizes nothing, even when the
  // process it launched is still running. An empty value means no expiry was
  // configured; a non-empty value must be a valid future timestamp.
  if (attestation.policy_expires_at) {
    const policyExpires = Date.parse(attestation.policy_expires_at)
    if (!Number.isFinite(policyExpires) || policyExpires <= now) return false
  }
  return true
}

export interface VerifyDeps {
  fetch?: (
    input: string,
    init?: { headers?: Record<string, string>; signal?: AbortSignal },
  ) => Promise<{
    ok: boolean
    status: number
    text(): Promise<string>
  }>
  /** The managed browser's argument vector, as read from the OS. */
  argv?: (pid: number) => Promise<string[]>
  commandLine?: (pid: number) => Promise<string>
  now?: () => number
}

/** ``sysctl`` MIB for macOS ``KERN_PROCARGS2``: ``(CTL_KERN, KERN_PROCARGS2, pid)``. */
const CTL_KERN = 1
const KERN_PROCARGS2 = 49
const MAX_ARGV_BYTES = 1 << 20

type ProcArgs2Reader = (pid: number) => string[]

let procArgs2Reader: ProcArgs2Reader | null | undefined

/**
 * Parse a ``KERN_PROCARGS2`` block: ``argc`` (native int), the executable path,
 * NUL padding, then ``argc`` NUL-terminated arguments.
 */
function parseProcArgs2(block: Uint8Array): string[] {
  if (block.length < 4) return []
  const argc = new DataView(block.buffer, block.byteOffset, block.byteLength).getInt32(0, true)
  if (argc < 1 || argc > 65536) return []
  const decoder = new TextDecoder()
  let index = 4
  while (index < block.length && block[index] !== 0) index++
  while (index < block.length && block[index] === 0) index++
  const argv: string[] = []
  for (let count = 0; count < argc; count++) {
    const start = index
    while (index < block.length && block[index] !== 0) index++
    if (index >= block.length) return []
    argv.push(decoder.decode(block.subarray(start, index)))
    index++
  }
  return argv
}

/**
 * The exact argument vector on macOS, read from the kernel.
 *
 * ``ps`` renders a flattened command line, so an argument containing spaces
 * (this run injects ``--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1``)
 * would arrive as five unrelated tokens and no real macOS browser could ever
 * verify. ``KERN_PROCARGS2`` is the only boundary-preserving source the OS
 * offers, and it also keeps empty arguments, which a whitespace split loses.
 */
async function darwinArgv(pid: number): Promise<string[]> {
  if (process.platform !== "darwin") return []
  if (procArgs2Reader !== undefined) return procArgs2Reader ? procArgs2Reader(pid) : []
  try {
    const ffi = (await import("bun:ffi")) as typeof import("bun:ffi")
    const lib = ffi.dlopen("libSystem.B.dylib", {
      sysctl: {
        args: [
          ffi.FFIType.ptr,
          ffi.FFIType.u32,
          ffi.FFIType.ptr,
          ffi.FFIType.ptr,
          ffi.FFIType.ptr,
          ffi.FFIType.u64,
        ],
        returns: ffi.FFIType.i32,
      },
    })
    procArgs2Reader = (target: number): string[] => {
      if (!Number.isInteger(target) || target <= 0) return []
      try {
        const mib = new Int32Array([CTL_KERN, KERN_PROCARGS2, target])
        const size = new BigUint64Array(1)
        if (lib.symbols.sysctl(ffi.ptr(mib), 3, null, ffi.ptr(size), null, 0n) !== 0) return []
        const total = Number(size[0])
        if (!(total > 4 && total <= MAX_ARGV_BYTES)) return []
        const block = new Uint8Array(total)
        if (lib.symbols.sysctl(ffi.ptr(mib), 3, ffi.ptr(block), ffi.ptr(size), null, 0n) !== 0) {
          return []
        }
        return parseProcArgs2(block)
      } catch {
        return []
      }
    }
  } catch {
    // No FFI (a non-Bun host): the caller falls back to the process table.
    procArgs2Reader = null
  }
  return procArgs2Reader ? procArgs2Reader(pid) : []
}

/** The managed browser's observed argv, read from the OS. */
export async function defaultArgv(pid: number): Promise<string[]> {
  if (!Number.isInteger(pid) || pid <= 0) return []
  if (process.platform === "linux") {
    try {
      // /proc is authoritative on Linux and cannot be truncated or re-quoted.
      const raw = await readFile(`/proc/${pid}/cmdline`, "utf8")
      const parts = raw.split("\u0000")
      while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop()
      if (parts.length > 0) return parts
    } catch {
      // Not a /proc process, or it exited: fall back to the process table.
    }
  }
  const exact = await darwinArgv(pid)
  if (exact.length > 0) return exact
  try {
    // -ww stops ps truncating a long Chromium command line to the terminal
    // width, which would otherwise look like a profile or proxy mismatch.
    const completed = await runCommand("ps", ["-p", String(pid), "-o", "command=", "-ww"])
    const text = completed.stdout.trim()
    return text === "" ? [] : text.split(/\s+/)
  } catch {
    return []
  }
}

/** The managed browser's observed command line, rendered from its argv. */
export async function defaultCommandLine(pid: number): Promise<string> {
  return (await defaultArgv(pid)).join(" ")
}

const USER_DATA_DIR_PREFIX = "--user-data-dir"
const PROXY_SERVER_PREFIX = "--proxy-server"
const PROXY_BYPASS_PREFIX = "--proxy-bypass-list"
/** The only bypass list that keeps loopback out of the direct-egress hole. */
const LOOPBACK_BYPASS = "--proxy-bypass-list=<-loopback>"
/** Inside a Linux network namespace the browser talks to the relay on loopback. */
const NETNS_PROXY = /^--proxy-server=http:\/\/127\.0\.0\.1:\d+$/

function sameArgv(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false
  return left.every((value, index) => value === right[index])
}

/**
 * Why an observed argument vector is not this run's confined browser, or `null`
 * when it is.
 *
 * Exact token equality, never substrings: a profile directory that merely
 * *precedes* the real one (`--user-data-dir=/p-evil` next to `/p`), a second
 * proxy argument, or a widened bypass list would all pass a substring test.
 */
function argvViolation(
  argv: readonly string[],
  record: BrowserEgressAttestation,
): string | null {
  const profile = `${USER_DATA_DIR_PREFIX}=${record.profile_dir}`
  let profiles = 0
  let profileExact = false
  let proxies = 0
  let proxyServer = ""
  for (const token of argv) {
    // Proxy-disabling and proxy-replacing arguments.
    if (token === "--no-proxy-server") {
      return "the running browser disables the proxy"
    }
    if (token === "--proxy-auto-detect") {
      return "the running browser may auto-detect a proxy"
    }
    if (token === "--proxy-pac-url" || token.startsWith("--proxy-pac-url=")) {
      return "the running browser resolves proxies through a PAC script"
    }
    if (token === PROXY_BYPASS_PREFIX || token.startsWith(`${PROXY_BYPASS_PREFIX}=`)) {
      // A prefix such as `<-loopback>,*` would widen direct egress.
      if (token !== LOOPBACK_BYPASS) {
        return "the running browser widens the proxy bypass list"
      }
    }
    if (token === USER_DATA_DIR_PREFIX || token.startsWith(`${USER_DATA_DIR_PREFIX}=`)) {
      profiles += 1
      if (token === profile) profileExact = true
      continue
    }
    if (token === PROXY_SERVER_PREFIX || token.startsWith(`${PROXY_SERVER_PREFIX}=`)) {
      proxies += 1
      proxyServer = token
    }
  }
  if (profiles !== 1 || !profileExact) {
    return "the running browser is not using the dedicated engagement profile"
  }
  if (proxies !== 1) {
    return "the running browser does not have exactly one forced proxy"
  }
  if ((record.network_backend ?? "") === "netns") {
    if (!NETNS_PROXY.test(proxyServer)) {
      return "the running browser does not use the namespace's loopback proxy"
    }
  } else if (proxyServer !== `${PROXY_SERVER_PREFIX}=${record.proxy_url}`) {
    return "the running browser does not use the attested proxy"
  }
  return null
}

interface ObservedBrowser {
  argv: string[]
  commandLine: string
}

async function observeBrowser(
  record: BrowserEgressAttestation,
  deps: VerifyDeps,
): Promise<ObservedBrowser> {
  if (deps.argv) {
    let argv: unknown
    try {
      argv = await deps.argv(record.browser_pid)
    } catch (error) {
      throw new BrowserEgressAttestationError(
        `the managed browser process could not be inspected: ${String(error)}`,
      )
    }
    if (!Array.isArray(argv) || argv.some((token) => typeof token !== "string")) {
      throw new BrowserEgressAttestationError(
        "the managed browser process reported an unreadable argument vector",
      )
    }
    const tokens = argv as string[]
    if (tokens.length === 0) {
      throw new BrowserEgressAttestationError(
        "the expected Argus-managed browser process is not running",
      )
    }
    return { argv: [...tokens], commandLine: tokens.join(" ") }
  }
  // Without an injected reader, use the exact argument vector rather than a
  // rendered command line. `defaultCommandLine` joins the vector and the
  // caller would have to split it again, which destroys any argument that
  // contains a space - the injected `--host-resolver-rules` does.
  if (!deps.commandLine) {
    let exact: unknown
    try {
      exact = await defaultArgv(record.browser_pid)
    } catch (error) {
      throw new BrowserEgressAttestationError(
        `the managed browser process could not be inspected: ${String(error)}`,
      )
    }
    if (!Array.isArray(exact) || exact.some((token) => typeof token !== "string")) {
      throw new BrowserEgressAttestationError(
        "the managed browser process reported an unreadable argument vector",
      )
    }
    const tokens = exact as string[]
    if (tokens.length === 0) {
      throw new BrowserEgressAttestationError(
        "the expected Argus-managed browser process is not running",
      )
    }
    return { argv: [...tokens], commandLine: tokens.join(" ") }
  }
  const readCommand = deps.commandLine
  let raw: unknown
  try {
    raw = await readCommand(record.browser_pid)
  } catch (error) {
    throw new BrowserEgressAttestationError(
      `the managed browser process could not be inspected: ${String(error)}`,
    )
  }
  // A non-string here (undefined, an object, a Promise someone forgot to
  // await) must never be coerced into an empty command line that skips checks.
  if (typeof raw !== "string") {
    throw new BrowserEgressAttestationError(
      "the managed browser process reported an unreadable command line",
    )
  }
  const commandLine = raw.trim()
  if (commandLine === "") {
    throw new BrowserEgressAttestationError(
      "the expected Argus-managed browser process is not running",
    )
  }
  return { argv: commandLine.split(/\s+/), commandLine }
}

interface LiveAttestation {
  version?: number
  run_id?: string
  engagement_id?: string
  scope_fingerprint?: string
  canary_nonce?: string
  checks?: Record<string, boolean>
  slot_id?: string
  proxy_instance_id?: string
  policy_version?: string
  policy_expires_at?: string
  network_backend?: string
  live?: {
    browser_command_line?: string
    browser_argv?: unknown
    browser_pid?: number
  }
}

/**
 * Re-check an attestation against live facts.
 *
 * Three independent observations must agree: the claimed browser process is
 * alive with the dedicated profile and forced proxy on its argument vector,
 * the proxy serving this run answers with the same identity and the same
 * observations, and the attestation has not expired. Any mismatch is a refusal.
 */
export async function verifyBrowserEgress(
  attestation: BrowserEgressAttestation | null | undefined,
  deps: VerifyDeps = {},
  options: BoundaryOptions = {},
): Promise<void> {
  if (!browserBoundaryEnforced(attestation, (deps.now ?? Date.now)(), options)) {
    throw new BrowserEgressAttestationError(
      "the attestation is missing, expired, or does not prove a boundary",
    )
  }
  const record = attestation as BrowserEgressAttestation

  // Defence in depth: re-assert the endpoints this function is about to talk
  // to before any request is made, so a future caller cannot widen them.
  if (!isLoopbackUrl(record.proxy_attest_url)) {
    throw new BrowserEgressAttestationError(
      "the proxy attestation endpoint is not a loopback endpoint",
    )
  }
  if (
    typeof record.proxy_finalize_url === "string" &&
    record.proxy_finalize_url !== "" &&
    !isLoopbackUrl(record.proxy_finalize_url)
  ) {
    throw new BrowserEgressAttestationError(
      "the proxy finalize endpoint is not a loopback endpoint",
    )
  }

  const observed = await observeBrowser(record, deps)
  const violation = argvViolation(observed.argv, record)
  if (violation !== null) {
    throw new BrowserEgressAttestationError(violation)
  }

  const request = deps.fetch ?? (fetch as VerifyDeps["fetch"])
  if (!request) {
    throw new BrowserEgressAttestationError("no HTTP client available for attestation")
  }
  let response: Awaited<ReturnType<NonNullable<VerifyDeps["fetch"]>>>
  try {
    response = await request(record.proxy_attest_url, {
      headers: { "x-argus-egress-token": record.proxy_token },
      // A proxy that stops answering must fail verification, not hang it.
      signal: AbortSignal.timeout(5_000),
    })
  } catch (error) {
    throw new BrowserEgressAttestationError(
      `the egress proxy did not answer: ${String(error)}`,
    )
  }
  if (!response.ok) {
    throw new BrowserEgressAttestationError(
      `the egress proxy refused attestation (status ${response.status})`,
    )
  }
  let live: LiveAttestation
  try {
    live = JSON.parse(await response.text()) as LiveAttestation
  } catch {
    throw new BrowserEgressAttestationError("the proxy attestation is not valid JSON")
  }
  if (!live || typeof live !== "object") {
    throw new BrowserEgressAttestationError("the proxy attestation is not a V2 boundary")
  }
  // Exact V2 identity equality, including missing values. A proxy response
  // that omits an identity field cannot inherit the attestation's identity.
  if (live.version !== 2) {
    throw new BrowserEgressAttestationError("the live proxy is not a V2 boundary")
  }
  if (live.run_id !== record.run_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different run")
  }
  if (live.engagement_id !== record.engagement_id) {
    throw new BrowserEgressAttestationError(
      "the proxy is not bound to this engagement",
    )
  }
  if (
    typeof live.scope_fingerprint !== "string" ||
    live.scope_fingerprint.trim() === ""
  ) {
    throw new BrowserEgressAttestationError(
      "the proxy does not report a verified target scope",
    )
  }
  if (live.scope_fingerprint !== record.scope_fingerprint) {
    throw new BrowserEgressAttestationError(
      "the proxy is bound to a different target scope",
    )
  }
  if (live.canary_nonce !== record.canary_nonce) {
    throw new BrowserEgressAttestationError("the canary nonce does not match this run")
  }
  if (!live.slot_id || live.slot_id !== record.slot_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different browser slot")
  }
  if (!live.proxy_instance_id || live.proxy_instance_id !== record.proxy_instance_id) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different proxy instance")
  }
  if (!live.policy_version || live.policy_version !== record.policy_version) {
    throw new BrowserEgressAttestationError("the proxy belongs to a different policy version")
  }
  if (live.policy_expires_at !== record.policy_expires_at) {
    throw new BrowserEgressAttestationError("the proxy reports a different policy window")
  }
  if (!live.network_backend || live.network_backend !== record.network_backend) {
    throw new BrowserEgressAttestationError("the proxy reports a different network backend")
  }
  // The live answer must re-prove every condition, not merely summarize it.
  if (!allChecksPass(live.checks)) {
    throw new BrowserEgressAttestationError("the proxy does not report a verified boundary")
  }
  const observation = live.live
  if (!observation || typeof observation !== "object") {
    throw new BrowserEgressAttestationError(
      "the proxy did not report live browser observations",
    )
  }
  if (observation.browser_pid !== record.browser_pid) {
    throw new BrowserEgressAttestationError(
      "the proxy and the process table disagree about the managed browser's process",
    )
  }
  // An empty command line used to skip this comparison silently; it is now a
  // refusal, because the proxy must prove it looked at the process table too.
  const reportedCommandLine = observation.browser_command_line
  if (typeof reportedCommandLine !== "string" || reportedCommandLine.trim() === "") {
    throw new BrowserEgressAttestationError(
      "the proxy did not report the managed browser's command line",
    )
  }
  if (reportedCommandLine !== observed.commandLine) {
    throw new BrowserEgressAttestationError(
      "the proxy and the process table disagree about the managed browser",
    )
  }
  // When the payload carries the argument vector, it must match token for
  // token: a rendered command line can hide quoting differences.
  if (observation.browser_argv !== undefined) {
    const reportedArgv = observation.browser_argv
    if (
      !Array.isArray(reportedArgv) ||
      reportedArgv.length === 0 ||
      reportedArgv.some((token) => typeof token !== "string")
    ) {
      throw new BrowserEgressAttestationError(
        "the proxy reported a malformed browser argument vector",
      )
    }
    if (!sameArgv(reportedArgv as string[], observed.argv)) {
      throw new BrowserEgressAttestationError(
        "the proxy and the process table disagree about the managed browser's arguments",
      )
    }
  }
}
