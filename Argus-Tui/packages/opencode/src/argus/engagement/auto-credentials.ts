/**
 * Run-scoped credential provisioning for targets that expose self-registration.
 *
 * The assessment pipeline's authenticated checks (web_scanner BOLA/BOPLA/cards,
 * playwright-bola, playwright-xss) need at least one real account; the
 * two-account verifier needs two distinct identities. An operator who points
 * `argus assess` at a self-registering lab should not have to hand-create
 * accounts first. When no usable credentials are configured, this creates two
 * accounts and logs in to capture tokens, without writing the operator's
 * stored credentials file.
 *
 * Every step is best-effort: a target without registration simply falls
 * through to the unauthenticated run it would have had anyway.
 */

import type { CredentialEntry, CredentialFile } from "./credentials"

const USER_AGENT = "Argus-Assessor/1.0"

interface Attempt {
  username: string
  password: string
}

async function postJson(url: string, body: unknown): Promise<Response | null> {
  try {
    return await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    })
  } catch {
    return null
  }
}

function tokenFromBody(text: string): string | undefined {
  try {
    const data = JSON.parse(text) as Record<string, unknown>
    const candidates = [
      data.token,
      data.access_token,
      data.accessToken,
      data.jwt,
      (data.data as Record<string, unknown> | undefined)?.token,
      (data.auth as Record<string, unknown> | undefined)?.token,
    ]
    for (const value of candidates) {
      if (typeof value === "string" && value.length > 8) return value
    }
  } catch {
    // Not JSON — a cookie/session login is still enough if Set-Cookie carried one.
  }
  return undefined
}

const REGISTER_PATHS = ["/register", "/api/register", "/api/v1/register", "/signup", "/api/signup"]
const LOGIN_PATHS = ["/login", "/api/login", "/api/auth/login", "/auth/login", "/signin"]

/**
 * Try the common register payload shapes. A Flask app with a fixed INSERT
 * column list rejects an unexpected `email` key, so username-only must be
 * attempted before the combined shape.
 */
async function register(origin: string, account: Attempt): Promise<boolean> {
  const shapes: Array<Record<string, string>> = [
    { username: account.username, password: account.password },
    { email: account.username, password: account.password },
    { username: account.username, email: account.username, password: account.password },
  ]
  for (const path of REGISTER_PATHS) {
    for (const body of shapes) {
      const res = await postJson(origin + path, body)
      if (!res) continue
      if (res.status >= 200 && res.status < 300) {
        const text = await res.text().catch(() => "")
        if (res.status < 300) return true
        void text
      }
      // 409 Conflict means the account already exists — usable.
      if (res.status === 409) return true
    }
  }
  return false
}

async function login(origin: string, account: Attempt): Promise<{ ok: boolean; token?: string }> {
  for (const path of LOGIN_PATHS) {
    const res = await postJson(origin + path, {
      username: account.username,
      password: account.password,
    })
    if (!res) continue
    if (res.status < 200 || res.status >= 300) continue
    const text = await res.text().catch(() => "")
    const found = tokenFromBody(text)
    const setCookie = res.headers.get("set-cookie")
    if (found || setCookie) return { ok: true, token: found }
  }
  return { ok: false }
}

/**
 * Create two accounts (attacker/victim) on a self-registering target and
 * return them as a CredentialFile. Returns null when registration/login does
 * not work.
 */
export async function autoProvisionCredentials(target: string): Promise<CredentialFile | null> {
  let origin: string
  try {
    origin = new URL(target).origin
  } catch {
    return null
  }

  const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)
    .toString(36)
    .padStart(3, "0")}`
  const accounts: Record<string, CredentialEntry> = {}
  for (const [role, tag] of [
    ["attacker", "a"],
    ["victim", "v"],
  ] as const) {
    const account = {
      username: `argus_${tag}_${suffix}`,
      password: `Argus-${suffix}-${tag}!9`,
    }
    const created = await register(origin, account)
    if (!created) continue
    const attempt = await login(origin, account)
    if (!attempt.ok) continue
    accounts[role] = {
      username: account.username,
      password: account.password,
      ...(attempt.token ? { authToken: attempt.token } : {}),
    }
  }

  const roles = Object.keys(accounts)
  if (roles.length === 0) return null
  return {
    roles: accounts,
    default_role: accounts.attacker ? "attacker" : roles[0],
  }
}

/**
 * Whether a configured credential actually authenticates against the target.
 * Used to decide whether stored (possibly stale, other-target) credentials
 * should be supplemented by auto-provisioning.
 */
export async function credentialsAuthenticate(
  target: string,
  entry: CredentialEntry,
): Promise<boolean> {
  try {
    const origin = new URL(target).origin
    const result = await login(origin, { username: entry.username, password: entry.password })
    return result.ok
  } catch {
    return false
  }
}
