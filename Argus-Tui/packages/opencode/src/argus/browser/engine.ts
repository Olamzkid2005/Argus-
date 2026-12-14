import type { Browser, BrowserContext, Page, Route } from "playwright"
import type { Observation } from "./types"
import {
  BrowserScope,
  BrowserScopeError,
  type ScopeViolation,
  isScopeableUrl,
} from "./scope-guard"
import { existsSync, mkdirSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  type BrowserEgressAttestation,
} from "./egress"
import type { ConfinedBrowserSession } from "./egress-bridge"
import { resolveStrictEgress, strictEgressFromEnvironment } from "./strict-mode"

/**
 * Whether the operator requires strict egress for this run.
 *
 * The decision is the Python workers' decision (one flag store, one answer),
 * with the environment variable honoured first exactly as Python does it. A
 * page or an agent cannot turn it off; an unreadable configuration resolves to
 * strict so an unconfined browser is never launched by accident.
 *
 * An explicit `env` argument is a test seam: it is parsed and nothing beyond
 * the environment is consulted.
 */
export function strictEgressEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env !== process.env) {
    return strictEgressFromEnvironment(env)?.enabled ?? false
  }
  return resolveStrictEgress().enabled
}

/**
 * Whether Chromium's real network traffic is confined.
 *
 * This is answered by an attestation that was verified at launch, never by an
 * environment variable. `ARGUS_BROWSER_EGRESS_ENFORCED` is deliberately not
 * read: a variable can request strict mode, it cannot create a boundary.
 */
export { browserBoundaryEnforced }

// ── Stealth: Realistic viewport size pool ──
// Common desktop viewport sizes collected from real user analytics.
// Randomly selected per context to avoid a fixed viewport fingerprint.
const VIEWPORT_POOL: Array<{ width: number; height: number }> = [
  { width: 1920, height: 1080 },  // Full HD (most common)
  { width: 1366, height: 768 },   // Common laptop
  { width: 1536, height: 864 },   // Common desktop
  { width: 1440, height: 900 },   // MacBook Pro
  { width: 1280, height: 720 },   // HD
  { width: 1600, height: 900 },   // Common external monitor
  { width: 1680, height: 1050 },  // Older desktop
  { width: 1280, height: 800 },   // Common laptop
  { width: 1920, height: 1200 },  // High-res laptop
  { width: 2560, height: 1440 },  // QHD
]

/** Pick a random realistic viewport from the pool. */
function randomViewport(): { width: number; height: number } {
  const idx = Math.floor(Math.random() * VIEWPORT_POOL.length)
  return VIEWPORT_POOL[idx]
}

/** Small random jitter (±2px) on viewport to avoid exact fingerprint matches. */
function jitterViewport(vp: { width: number; height: number }): { width: number; height: number } {
  const jitter = (n: number) => n + Math.floor(Math.random() * 5) - 2  // ±2px
  return { width: jitter(vp.width), height: jitter(vp.height) }
}

// ── Stealth: User-Agent rotation pool ──
// Modern Chrome versions with realistic platform strings.
// Rotated randomly per context to prevent UA-based fingerprinting.
const UA_POOL: string[] = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
]

/** Pick a random realistic User-Agent from the pool. */
function randomUserAgent(): string {
  return UA_POOL[Math.floor(Math.random() * UA_POOL.length)]
}

// ── Stealth: Realistic Accept-Language values ──
const ACCEPT_LANGUAGE_POOL = [
  "en-US,en;q=0.9",
  "en-US,en;q=0.9,es;q=0.8",
  "en-US,en;q=0.9,fr;q=0.8",
  "en-US,en;q=0.9,de;q=0.8",
  "en,en-US;q=0.9",
]

function randomAcceptLanguage(): string {
  return ACCEPT_LANGUAGE_POOL[Math.floor(Math.random() * ACCEPT_LANGUAGE_POOL.length)]
}



export interface BrowserEngine {
  launch(headless?: boolean, userAgent?: string): Promise<void>
  createContext(options?: BrowserEngineOptions): Promise<BrowserContext>
  navigate(url: string): Promise<Page>
  observe(page: Page, statusCode?: number): Promise<Observation>
  captureScreenshot(page: Page): Promise<Buffer>
  close(): Promise<void>
}

export interface BrowserEngineOptions {
  /** Custom viewport dimensions. Default: randomly selected from realistic pool */
  viewport?: { width: number; height: number }
  /** Custom User-Agent string. Falls back to a realistic mobile/desktop UA. */
  userAgent?: string
  /** Locale override. Default: en-US */
  locale?: string
  /** Timezone override. Default: America/New_York */
  timezoneId?: string
  /** Directory to store HAR files. Recording also requires captureHar=true. */
  harDir?: string
  /** Evidence-policy gate for HAR recording. Defaults to false (no recording). */
  captureHar?: boolean
  /** Directory for Playwright videos. Recording also requires captureVideo=true. */
  videoDir?: string
  /** Evidence-policy gate for video recording. Defaults to false. */
  captureVideo?: boolean
  /** Disable random viewport jitter. Default: false */
  disableViewportJitter?: boolean
  /** Disable mouse movement simulation. Default: false */
  disableMouseSimulation?: boolean
  /** Disable WebGL/Canvas fingerprint spoofing. Default: false */
  disableFingerprintSpoofing?: boolean
}

export interface PlaywrightEngineScopeOptions {
  /**
   * Explicitly authorized entries for this run (host/port, origin, or glob).
   * The engagement target is normally passed here by the caller; with none the
   * first navigation pins the run's own origin instead.
   */
  allowedTargets?: string[]
  /** `enforce` (default) aborts out-of-scope requests; `warn` logs and allows. */
  mode?: "enforce" | "warn"
  /**
   * A verified confined-browser session from the Argus egress supervisor.
   * Required when strict egress is enabled: without it there is no OS-level
   * boundary and the engine refuses to launch.
   */
  confined?: ConfinedBrowserSession
  /**
   * Who owns the confined session's lifetime.
   *
   * `"engine"` (default) stops the supervisor when the engine closes. The
   * production wrapper uses `"external"`: verifiers close and relaunch the
   * browser between steps, and the same attested session must survive that so
   * the run does not silently become unconfined. The wrapper stops it in its
   * own `finally`.
   */
  confinedLifetime?: "engine" | "external"
  /**
   * Development/test only. Never set by production code. It permits an
   * unconfined browser for unit tests that do not exercise the network
   * boundary, and it is refused when NODE_ENV is "production".
   */
  developmentUnconfined?: boolean
}

export class PlaywrightEngine implements BrowserEngine {
  private browser: Browser | null = null
  private context: BrowserContext | null = null
  /** Parsed-origin authorization applied to every navigation and subresource. */
  readonly scope: BrowserScope
  private harPath: string | null = null
  /** Tracks all HAR files created across multiple context switches. */
  private allHarPaths: string[] = []
  /** Stores response headers for each page's main navigation. */
  private navigationResponseHeaders = new WeakMap<Page, Record<string, string>>()
  /** Stores stealth options from the last createContext() call. */
  private _stealthOptions: { disableMouseSimulation?: boolean } = {}
  /** The confined session this engine launched through, if any. */
  private confined: ConfinedBrowserSession | null = null
  /** Set only after the attestation and canary checks succeed at launch. */
  private verifiedAttestation: BrowserEgressAttestation | null = null
  private confinedLifetime: "engine" | "external"
  private developmentUnconfined: boolean

  constructor(options?: PlaywrightEngineScopeOptions) {
    this.scope = new BrowserScope(options?.allowedTargets ?? [], options?.mode ?? "enforce")
    this.confined = options?.confined ?? null
    this.confinedLifetime = options?.confinedLifetime ?? "engine"
    this.developmentUnconfined = options?.developmentUnconfined === true
    if (this.developmentUnconfined && process.env.NODE_ENV === "production") {
      throw new BrowserEgressAttestationError(
        "an unconfined browser is development-only and is refused in production",
      )
    }
  }

  /** Whether this engine currently holds a verified egress attestation. */
  get egressEnforced(): boolean {
    return browserBoundaryEnforced(this.verifiedAttestation, Date.now(), {
      allowNetworkOnly: this.confined?.allowNetworkOnly === true,
    })
  }

  /** Requests refused by the scope guard, in order. */
  get scopeViolations(): ScopeViolation[] {
    return this.scope.violations
  }

  async launch(headless = true, userAgent?: string): Promise<void> {
    const { chromium } = await import("playwright")

    // Every production launch requires an attested confined session. There is
    // no strict/non-strict switch here: request routing alone is not an OS
    // boundary, and a missing supervisor is a refusal. The explicit
    // development flag is the only unconfined path, and it is refused when
    // NODE_ENV is "production".
    if (!this.confined && !this.developmentUnconfined) {
      throw new BrowserEgressAttestationError(
        "browser launch requires an attested confined session; Playwright request " +
          "routing is not an OS-level network boundary",
      )
    }

    if (this.confined) {
      // The session launches Chromium through the Argus launcher (Playwright's
      // own pipe transport), proves the proxy path with the canary, then
      // attests the running process. It throws rather than downgrade.
      this.browser = await this.confined.launchBrowser(headless)
      const attestation = this.confined.attestation
      if (!attestation) {
        throw new BrowserEgressAttestationError(
          "the confined browser was not attested after launch",
        )
      }
      await this.confined.verify()
      this.verifiedAttestation = attestation
      return
    }

    // Gap 7.5: Comprehensive stealth/evasion to avoid WAF and bot detection:
    // --disable-blink-features=AutomationControlled: Hides navigator.webdriver
    // --no-sandbox: Required for Docker/CI environments
    // --disable-gpu: Reduces fingerprinting surface in headless mode
    // --disable-dev-shm-usage: Avoids /dev/shm exhaustion in containers
    // --disable-client-side-phishing-detection: Reduces detection surface
    // --disable-component-update: Prevents update checks that reveal automation
    // --disable-background-networking: Reduces unexpected network requests
    // --disable-sync: Prevents sync traffic that can identify browser as automated
    // --disable-features=IsolateOrigins,site-per-process: Reduces isolation fingerprints
    this.browser = await chromium.launch({
      headless,
      args: [
        "--no-sandbox",
        "--disable-blink-features=AutomationControlled",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-client-side-phishing-detection",
        "--disable-component-update",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-features=IsolateOrigins,site-per-process",
      ],
    })
  }

  async createContext(options?: BrowserEngineOptions): Promise<BrowserContext> {
    if (!this.browser) throw new Error("Browser not launched")
    // A verifier step starts here. Re-check the live boundary so a policy
    // expiry, revocation or dead proxy discovered after launch stops the next
    // step instead of relying on the launch-time snapshot.
    if (this.confined) {
      await this.confined.verify()
      this.verifiedAttestation = this.confined.attestation
    }
    // Close the previous context before creating a new one to avoid context leaks.
    // Verifiers (bola.ts, priv-esc.ts) call createContext() multiple times per
    // access check — without this guard, each call leaks an orphaned context.
    if (this.context) {
      // Close the previous HAR file if one was being recorded
      await this.context.close().catch(() => {})
      this.context = null
    }

    // ── Stealth: Store options for use in other methods (e.g. navigate) ──
    this._stealthOptions = {
      disableMouseSimulation: options?.disableMouseSimulation ?? false,
    }

    // ── Stealth: Random viewport from pool with slight jitter ──
    const baseViewport = options?.viewport ?? randomViewport()
    const viewport = options?.disableViewportJitter ? baseViewport : jitterViewport(baseViewport)

    // Build context options with stealth-friendly defaults
    const ctxOptions: Record<string, unknown> = {
      viewport,
      userAgent: options?.userAgent ?? randomUserAgent(),
      locale: options?.locale ?? "en-US",
      timezoneId: options?.timezoneId ?? "America/New_York",
      // Set geolocation to a realistic default (NYC) to avoid detection
      geolocation: { latitude: 40.7128, longitude: -74.006 },
      permissions: ["geolocation"],
      // Disable proxy auto-config to prevent PAC-related leaks
      bypassCSP: false,
      // A service worker runs outside the page's request interception: its
      // fetches would bypass the context route guard entirely.
      serviceWorkers: "block" as const,
      // Reduce automation fingerprints
      colorScheme: "light",
      reducedMotion: "no-preference",
      forcedColors: "none",
      // WebRTC: prevent real IP leaks through STUN requests by restricting
      // WebRTC to proxy/TURN relays only. This prevents the browser from
      // exposing the real public IP via STUN discovery, which is a common
      // fingerprint used by bot detection systems.
      webrtc: {
        ipHandlingPolicy: "disable_non_proxied_udp",
      },
    }

    // HAR is a privacy-sensitive capture mode: a caller-supplied directory is
    // not sufficient authorization. Production evidence config must opt in.
    if (options?.harDir && options.captureHar === true) {
      if (!existsSync(options.harDir)) {
        mkdirSync(options.harDir, { recursive: true })
      }
      const timestamp = Date.now()
      this.harPath = join(options.harDir, `session-${timestamp}.har`)
      // Track this HAR file path so we can aggregate all entries later
      this.allHarPaths.push(this.harPath)
      ctxOptions.recordHar = {
        path: this.harPath,
        content: "embed" as const,  // Embed request/response bodies directly
      }
    }

    if (options?.videoDir && options.captureVideo === true) {
      if (!existsSync(options.videoDir)) {
        mkdirSync(options.videoDir, { recursive: true })
      }
      ctxOptions.recordVideo = {
        dir: options.videoDir,
        size: viewport,
      }
    }

    this.context = await this.browser.newContext(ctxOptions)

    // ── Stealth: Set extra HTTP headers after context creation ──
    // Playwright's newContext() doesn't accept extraHTTPHeaders directly.
    // Must be set via setExtraHTTPHeaders() after the context is created.
    // This spoofs Accept-Language to match the locale and prevent
    // language-based fingerprinting by bot detection systems.
    const acceptLanguage = randomAcceptLanguage()
    await this.context.setExtraHTTPHeaders({
      "Accept-Language": acceptLanguage,
    })

    // ── Scope guard: every request in this context, for its whole lifetime ──
    // A context carries the logged-in session, so the guard has to sit at the
    // context rather than on one page: navigations, XHR/fetch, subresources,
    // iframes, popups and redirect hops all pass through here. Aborting is what
    // keeps session cookies and `Authorization` headers off an out-of-scope
    // host — the request is stopped before the browser reads them.
    await this.context.route("**/*", (route) => this.guardRequest(route))

    // WebSocket handshakes are not HTTP requests and do not pass through the
    // route guard; without this a page could open an unauthorized socket.
    // Older Playwright builds do not implement it, and then the capability
    // report must not claim WebSocket coverage.
    if (typeof this.context.routeWebSocket === "function") {
      await this.context.routeWebSocket("**/*", (ws) => {
        const url = ws.url()
        // A socket is authorized as the origin it connects to: ws is the plain
        // form of http and wss the secure form of https.
        const asOrigin = url.replace(/^ws(s?):\/\//i, "http$1://")
        const decision = isScopeableUrl(asOrigin)
          ? this.scope.authorize(asOrigin)
          : { authorized: false, reason: `unsupported scheme ${url.split(":", 1)[0]}` }
        if (decision.authorized) {
          ws.connectToServer()
          return
        }
        this.scope.recordViolation(url, decision.reason, false)
        // Closing without connecting is the only refusal a WebSocket route has.
        ws.close({ code: 1008, reason: "blocked by scope" }).catch((error: unknown) => {
          console.error(`[browser-scope] could not close websocket ${url}: ${String(error)}`)
        })
      })
    }

    // ── Stealth: Apply comprehensive patches to remove automation fingerprints ──
    // Removes navigator.webdriver property, overrides navigator.plugins length,
    // patches Chrome runtime objects, spoofs WebGL vendor/renderer strings,
    // and adds canvas fingerprint randomization.
    // Skip entirely if the caller explicitly disabled fingerprint spoofing.
    if (!options?.disableFingerprintSpoofing) {
      await this.context.addInitScript(() => {
        // 1. Remove the webdriver property that Playwright sets
        Object.defineProperty(navigator, "webdriver", {
          get: () => undefined,
        })

        // 2. Override navigator.plugins to report a realistic length (typically 5 in Chrome)
        Object.defineProperty(navigator, "plugins", {
          get: () => [1, 2, 3, 4, 5] as unknown as PluginArray,
        })

        // 3. Override navigator.languages to match the locale setting
        Object.defineProperty(navigator, "languages", {
          get: () => ["en-US", "en"],
        })

        // 4. Override navigator.hardwareConcurrency to report a realistic CPU core count
        //    (Playwright's default of 1 or the actual high core count is a fingerprint)
        Object.defineProperty(navigator, "hardwareConcurrency", {
          get: () => Math.min(16, navigator.hardwareConcurrency || 4),
          configurable: true,
        })

        // 5. Remove the chrome.runtime object that is only present in extensions
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const win = window as any
        if (win.chrome) {
          win.chrome.runtime = undefined
        }

        // 6. Override navigator.deviceMemory to report a realistic RAM value (4-8 GB)
        //    This prevents sites from detecting unusual memory configurations
        const memoryValues = [4, 8]
        Object.defineProperty(navigator, "deviceMemory", {
          get: () => memoryValues[Math.floor(Math.random() * memoryValues.length)],
          configurable: true,
        })

        // 7. WebGL vendor/renderer spoofing — override WebGLRenderingContext
        //    getParameter to return realistic GPU strings instead of the default
        //    "SwiftShader" or "Google" renderer that Playwright exposes.
        const getParameterProxyHandler = {
          apply: function (target: any, thisArg: any, args: any[]) {
            const param = args[0]
            // WebGLRenderingContext.UNMASKED_VENDOR_WEBGL = 37445
            // WebGLRenderingContext.UNMASKED_RENDERER_WEBGL = 37446
            if (param === 37445) {
              return "Intel Inc."
            }
            if (param === 37446) {
              // Return a realistic Intel GPU renderer string
              const renderers = [
                "Intel(R) UHD Graphics 620",
                "Intel(R) Iris(R) Xe Graphics",
                "Intel(R) UHD Graphics 630",
                "Intel(R) Iris Plus Graphics 655",
              ]
              return renderers[Math.floor(Math.random() * renderers.length)]
            }
            return Reflect.apply(target, thisArg, args)
          },
        }

        // Try to patch the WebGL context's getParameter
        try {
          const canvas = document.createElement("canvas")
          const gl = canvas.getContext("webgl") as any
          if (gl && gl.getParameter) {
            gl.getParameter = new Proxy(gl.getParameter, getParameterProxyHandler)
          }
          // Also patch the experimental-webgl context
          const gl2 = canvas.getContext("webgl2") as any
          if (gl2 && gl2.getParameter) {
            gl2.getParameter = new Proxy(gl2.getParameter, getParameterProxyHandler)
          }
        } catch {
          // WebGL patching is best-effort
        }

        // 8. Canvas fingerprint randomization: add subtle noise to canvas
        //    toDataURL and toBlob results. This prevents canvas fingerprinting
        //    from uniquely identifying the browser instance.
        try {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const originalToDataURL = (HTMLCanvasElement.prototype as any).toDataURL
          if (originalToDataURL) {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            ;(HTMLCanvasElement.prototype as any).toDataURL = function (...args: any[]) {
              const dataUrl = originalToDataURL.apply(this, args)
              // Only add noise ~20% of the time to avoid suspicious patterns
              if (Math.random() < 0.2 && dataUrl.startsWith("data:image/png")) {
                // Slightly modify one pixel of the PNG base64 data near the end
                // to produce a unique-but-subtle fingerprint mutation
                const idx = Math.floor(dataUrl.length * 0.95) + Math.floor(Math.random() * 16)
                if (idx < dataUrl.length) {
                  const char = dataUrl[idx]
                  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
                  const altChar = alphabet[Math.floor(Math.random() * alphabet.length)]
                  if (altChar !== char) {
                    return dataUrl.substring(0, idx) + altChar + dataUrl.substring(idx + 1)
                  }
                }
              }
              return dataUrl
            }
          }
        } catch {
          // Canvas noise is best-effort
        }

        // 9. AudioContext fingerprint noise: add subtle gain modulation
        //    to prevent audio fingerprinting from uniquely identifying
        //    the automation instance. Same approach as canvas noise but
        //    for the audio pipeline.
        try {
          const originalGetChannelData = (AudioBuffer.prototype as any).getChannelData
          if (originalGetChannelData) {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            ;(AudioBuffer.prototype as any).getChannelData = function (channel: number) {
              const data = originalGetChannelData.call(this, channel)
              // Apply ~10% noise to a small portion of samples
              // Real browsers have minor analog-to-digital variation,
              // so subtle noise actually makes us look more human.
              if (Math.random() < 0.15) {
                for (let i = 0; i < data.length; i += 64) {
                  // Modify every 64th sample by ±0.0001 (below human hearing threshold)
                  data[i] += (Math.random() - 0.5) * 0.0002
                }
              }
              return data
            }
          }
        } catch {
          // AudioContext noise is best-effort
        }

        // 10. Override navigator.connection to report realistic network
        //     characteristics. Headless browsers often expose "unknown" or
        //     missing connection properties which Cloudflare flags.
        try {
          const connTypes = ["4g", "4g", "4g", "5g"]
          const effectiveType = connTypes[Math.floor(Math.random() * connTypes.length)]
          Object.defineProperty(navigator, "connection", {
            get: () => ({
              effectiveType,
              rtt: 50 + Math.floor(Math.random() * 150),
              downlink: 5 + Math.random() * 45,
              saveData: false,
              onchange: null,
            }),
            configurable: true,
          })
        } catch {
          // Connection spoofing is best-effort
        }

        // 11. Override navigator.platform to report a realistic OS platform.
        //     Uses the userAgent string from the current context to determine
        //     the correct platform, avoiding direct UA reads inside the getter
        //     (which could cause issues if navigator.userAgent is proxied).
        try {
          const ua = navigator.userAgent || ""
          const selected = ua.includes("Macintosh") ? "MacIntel"
            : ua.includes("Linux") ? "Linux x86_64"
            : "Win32"
          Object.defineProperty(navigator, "platform", {
            get: () => selected,
            configurable: true,
          })
        } catch {
          // Platform spoofing is best-effort
        }

        // 12. Ensure document.visibilityState is "visible" and
        //     document.hidden is false. Headless browsers sometimes report
        //     hidden state which is a strong automation signal.
        try {
          // Only patch if the document is currently reporting hidden.
          // If we're visible already (most cases), skip the override.
          if (document.hidden) {
            Object.defineProperty(document, "hidden", {
              get: () => false,
              configurable: true,
            })
            Object.defineProperty(document, "visibilityState", {
              get: () => "visible" as DocumentVisibilityState,
              configurable: true,
            })
          }
        } catch {
          // Visibility patch is best-effort
        }
      })
    }

    return this.context
  }

  /** Returns the path to the most recent HAR file, or null if HAR was not captured. */
  getHarPath(): string | null {
    return this.harPath
  }

  /**
   * Returns all HAR file paths created across all context switches.
   * Use this after the engine is closed to aggregate all captured traffic.
   */
  getAllHarPaths(): string[] {
    return [...this.allHarPaths]
  }

  /** Returns the HAR directory if HAR was enabled, otherwise null. */
  getHarDir(): string | null {
    if (this.allHarPaths.length === 0) return null
    const dir = join(this.allHarPaths[0], "..")
    try {
      return require("path").resolve(dir)
    } catch {
      return dir
    }
  }

  /**
   * Simulate human-like mouse movement using bezier curves.
   * Moves the mouse along a curved path from a random starting position
   * to a target position, with realistic acceleration/deceleration.
   *
   * @param page - The page to move the mouse on.
   * @param targetX - Target X coordinate.
   * @param targetY - Target Y coordinate.
   * @param steps - Number of movement steps (default 10-20 random).
   */
  async simulateMouseMove(
    page: Page,
    targetX: number,
    targetY: number,
    steps?: number,
  ): Promise<void> {
    const numSteps = steps ?? 10 + Math.floor(Math.random() * 10)  // 10-19 steps

    // Pick a random starting position (somewhere around center-left of viewport)
    const startX = 50 + Math.random() * 200
    const startY = 100 + Math.random() * 400

    // Generate two random control points for the bezier curve to create
    // realistic curved mouse paths (humans don't move in straight lines)
    const cp1x = startX + (targetX - startX) * 0.3 + (Math.random() - 0.5) * 100
    const cp1y = startY + (targetY - startY) * 0.2 + (Math.random() - 0.5) * 80
    const cp2x = startX + (targetX - startX) * 0.7 + (Math.random() - 0.5) * 100
    const cp2y = startY + (targetY - startY) * 0.8 + (Math.random() - 0.5) * 80

    // Move in steps along the cubic bezier curve
    for (let i = 0; i < numSteps; i++) {
      const t = (i + 1) / numSteps
      // Cubic bezier: B(t) = (1-t)³·P0 + 3(1-t)²·t·P1 + 3(1-t)·t²·P2 + t³·P3
      const x =
        (1 - t) ** 3 * startX +
        3 * (1 - t) ** 2 * t * cp1x +
        3 * (1 - t) * t ** 2 * cp2x +
        t ** 3 * targetX
      const y =
        (1 - t) ** 3 * startY +
        3 * (1 - t) ** 2 * t * cp1y +
        3 * (1 - t) * t ** 2 * cp2y +
        t ** 3 * targetY

      await page.mouse.move(x, y)

      // Variable delay between moves (10-40ms) to simulate varying human speed
      await page.waitForTimeout(10 + Math.random() * 30)
    }
  }

  /**
   * The scope decision for one request, applied as abort/continue.
   *
   * Kept separate from navigate() because the context guard sees requests the
   * verifier never asked for: a `<script src>` pointing off-origin, an iframe,
   * a popup, an XHR, or a redirect hop the initial URL did not mention.
   */
  private async guardRequest(route: Route): Promise<void> {
    const request = route.request()
    const url = request.url()

    // Only http(s) is a network request the scope can decide. Everything else
    // is refused: `file:` reaches the local filesystem, and data:/blob: are
    // harmless only because nothing else can load them, which is not a reason
    // to let an unsupported scheme through the guard.
    if (!isScopeableUrl(url)) {
      const scheme = (url.split(":", 1)[0] || "").toLowerCase()
      if (scheme === "data" || scheme === "blob" || scheme === "about") {
        await route.continue().catch(() => {})
        return
      }
      this.scope.recordViolation(url, `unsupported scheme ${scheme || "?"}`, false)
      await this._abort(route)
      return
    }

    const decision = this.scope.authorize(url)
    if (decision.authorized) {
      await route.continue().catch(() => {})
      return
    }

    let navigation = false
    try {
      navigation = request.isNavigationRequest()
    } catch {
      navigation = false
    }
    this.scope.recordViolation(url, decision.reason, navigation)

    if (this.scope.mode === "warn") {
      await route.continue().catch(() => {})
      return
    }
    await this._abort(route)
  }

  /** Abort a request, recording the failure instead of swallowing it.
   *
   * A silent `.catch(() => {})` on an abort is how a request the guard meant
   * to stop can proceed unnoticed. The failure is logged and kept as a
   * violation so it is visible in the run's report.
   */
  private async _abort(route: Route): Promise<void> {
    try {
      await route.abort("blockedbyclient")
    } catch (error) {
      const url = route.request().url()
      this.scope.recordViolation(url, `abort failed: ${String(error)}`, false)
      console.error(`[browser-scope] could not abort ${url}: ${String(error)}`)
    }
  }

  async navigate(url: string): Promise<Page> {
    if (!this.context) throw new Error("No browser context")
    // Re-derive the boundary from live facts before every navigation. The
    // launch attestation is a snapshot; an expired or revoked window, a dead
    // browser or a dead proxy must refuse the next navigation.
    if (this.confined) {
      await this.confined.verify()
      this.verifiedAttestation = this.confined.attestation
    }

    // Strict mode refuses a path whose boundary is not attested for *this*
    // engine. The check is the verified attestation, not an environment
    // variable, and it also catches an attestation that expired mid-run.
    if (strictEgressEnabled() && !this.egressEnforced) {
      const reason =
        "strict egress: browser network confinement is not attested for this run " +
        "(route interception alone is not an OS-level boundary)"
      this.scope.recordViolation(url, reason, true)
      throw new BrowserScopeError(url, reason)
    }

    // A run with no explicit entries has no authorized origin at all, and the
    // first navigation does not get to name one: whatever URL a finding or a
    // redirect chain mentions would then authorize itself. It is refused
    // before a page is created and before any request (or session header)
    // leaves the process. With entries, the decision is theirs.
    const decision = this.scope.authorize(url)
    if (!decision.authorized && this.scope.mode === "enforce") {
      this.scope.recordViolation(url, decision.reason, true)
      throw new BrowserScopeError(url, decision.reason)
    }

    const page: Page = await this.context.newPage()
    const response = await page.goto(url, { waitUntil: "networkidle", timeout: 30000 })
    // Store the response headers for this page so observe() can access them.
    // This is the only reliable way to get response headers in Playwright —
    // the Performance API in the browser context does not expose headers.
    if (response) {
      this.navigationResponseHeaders.set(page, response.headers())
    }

    // ── Stealth: After navigation, simulate a brief human-like mouse movement ──
    try {
      // Move to a position slightly in from the current scroll position.
      // Skip if the caller explicitly disabled mouse simulation.
      if (!this._stealthOptions.disableMouseSimulation) {
        const vp = page.viewportSize()
        if (vp) {
          await this.simulateMouseMove(
            page,
            Math.floor(vp.width * 0.3 + Math.random() * vp.width * 0.4),
            Math.floor(vp.height * 0.3 + Math.random() * vp.height * 0.4),
            5 + Math.floor(Math.random() * 8),
          )
        }
      }
    } catch {
      // Mouse simulation is best-effort
    }

    return page
  }

  async observe(page: Page, statusCode?: number): Promise<Observation> {
    const domSnapshot = await page.content()

// Extract actual response headers from the page's main response using
    // Playwright's native Response object (available via the page's ongoing
    // request tracking). This is more reliable than the Performance API which
    // has limited header access in browser contexts.
    // Extract response headers from the page's main navigation.
    // We stored these in navigate() using Playwright's Response.headers() API,
    // which has full access to all HTTP response headers. Fall back to empty
    // object if the page wasn't navigated through this engine.
    let responseHeaders: Record<string, string> = {}
    try {
      const storedHeaders = this.navigationResponseHeaders.get(page)
      if (storedHeaders) {
        responseHeaders = storedHeaders
      }
    } catch {
      // Header extraction best-effort
    }

    return {
      url: page.url(),
      domSnapshot,
      responseHeaders,
      statusCode: statusCode ?? 200,
      timestamp: new Date().toISOString(),
    }
  }

  async captureScreenshot(page: Page): Promise<Buffer> {
    return page.screenshot({ type: "png", fullPage: true })
  }

  async close(): Promise<void> {
    if (this.context) {
      await this.context.close().catch(() => {})
      this.context = null
    }
    if (this.browser) {
      await this.browser.close().catch(() => {})
      this.browser = null
    }
    // A closed engine cannot claim enforcement, even when the wrapper owns the
    // confined session and will stop it. The session is kept for a relaunch
    // only in the external-lifetime case.
    this.verifiedAttestation = null
    if (this.confined && this.confinedLifetime === "engine") {
      await this.confined.stop().catch(() => {})
      this.confined = null
    }
    this.harPath = null
    this.allHarPaths = []
  }
}
