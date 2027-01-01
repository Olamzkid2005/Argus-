// IMPORTANT: Set env vars BEFORE any imports from src/ directory
// xdg-basedir reads env vars at import time, so we must set these first
import os from "os"
import path from "path"
import fs from "fs/promises"
import { setTimeout as sleep } from "node:timers/promises"
import { afterAll } from "bun:test"

// Set XDG env vars FIRST, before any src/ imports
const dir = path.join(os.tmpdir(), "opencode-test-data-" + process.pid)
await fs.mkdir(dir, { recursive: true })
afterAll(async () => {
  // Remove the test-only master key so a long-lived machine does not accumulate
  // one keychain entry per suite run. Best-effort: this touches only the
  // namespaced entry set above, never the production one.
  try {
    const { EncryptionManager } = await import("../src/argus/storage/encryption")
    await EncryptionManager.destroy()
  } catch {
    /* keychain cleanup is best-effort */
  }

  const busy = (error: unknown) =>
    typeof error === "object" && error !== null && "code" in error && error.code === "EBUSY"
  const rm = async (left: number): Promise<void> => {
    Bun.gc(true)
    await sleep(100)
    return fs.rm(dir, { recursive: true, force: true }).catch((error) => {
      if (!busy(error)) throw error
      if (left <= 1) throw error
      return rm(left - 1)
    })
  }

  // Windows can keep SQLite WAL handles alive until GC finalizers run, so we
  // force GC and retry teardown to avoid flaky EBUSY in test cleanup.
  await rm(30)
})

process.env["XDG_DATA_HOME"] = path.join(dir, "share")
process.env["XDG_CACHE_HOME"] = path.join(dir, "cache")
process.env["XDG_CONFIG_HOME"] = path.join(dir, "config")
process.env["XDG_STATE_HOME"] = path.join(dir, "state")

// ── Argus data isolation ──
// Every Argus storage path derives from StoragePaths.basePath, which falls back
// to ~/.argus. Nothing in the suite set ARGUS_DATA_DIR, so any test that built
// the default EngagementStore wrote real engagement directories into the
// developer's home — ~9,000 of them had accumulated, plus ~950 plaintext
// engagement.db.decrypted scratch copies. Pinning the base path here makes the
// whole suite hermetic.
process.env["ARGUS_DATA_DIR"] = path.join(dir, "argus-data")

// An ambient ARGUS_MODE=1 (a developer shell export, not set in CI) makes
// config loading merge the default twinjar/radiochron/mcpAD/pentester MCP
// servers, which turns bare config-loading tests into 10-key configs and hangs
// connect-timeout tests on servers that were never asked for. Delete it so the
// suite is hermetic; tests that need Argus mode set it explicitly.
delete process.env["ARGUS_MODE"]

// CI and local runs have no operator master key in this isolated data dir.
// Protected writes would otherwise fail closed in every test that does not
// initialise encryption itself. Explicitly opt into the plaintext test path;
// the encryption suites clear this variable when they test the refusal.
process.env["ARGUS_ALLOW_PLAINTEXT_FALLBACK"] = "1"

// ── Argus keychain isolation ──
// EncryptionManager reads and writes the OS keychain under service "argus",
// account "master-key". The encryption suites call destroy() + initialize() to
// get a clean key, so running them *rotated the developer's real master key*,
// making every previously encrypted engagement and evidence package
// undecryptable. A per-process namespace keeps the production entry
// untouchable while still exercising the real keychain code path.
//
// Set unconditionally (not via ??=): the point is that a stray environment
// variable cannot re-point the test suite at the real key.
process.env["ARGUS_KEYCHAIN_SERVICE"] = `argus-test-${process.pid}`
process.env["ARGUS_KEYCHAIN_ACCOUNT"] = "master-key"
process.env["OPENCODE_MODELS_PATH"] = path.join(import.meta.dir, "tool", "fixtures", "models-api.json")
process.env["OPENCODE_EXPERIMENTAL_EVENT_SYSTEM"] = "true"
process.env["OPENCODE_EXPERIMENTAL_WORKSPACES"] = "true"

// Set test home directory to isolate tests from user's actual home directory
// This prevents tests from picking up real user configs/skills from ~/.claude/skills
const testHome = path.join(dir, "home")
await fs.mkdir(testHome, { recursive: true })
process.env["OPENCODE_TEST_HOME"] = testHome

// Set test managed config directory to isolate tests from system managed settings
const testManagedConfigDir = path.join(dir, "managed")
process.env["OPENCODE_TEST_MANAGED_CONFIG_DIR"] = testManagedConfigDir

// Write the cache version file to prevent global/index.ts from clearing the cache
const cacheDir = path.join(dir, "cache", "opencode")
await fs.mkdir(cacheDir, { recursive: true })
await fs.writeFile(path.join(cacheDir, "version"), "14")

// Clear provider and server auth env vars to ensure clean test state
delete process.env["ANTHROPIC_API_KEY"]
delete process.env["OPENAI_API_KEY"]
delete process.env["GOOGLE_API_KEY"]
delete process.env["GOOGLE_GENERATIVE_AI_API_KEY"]
delete process.env["AZURE_OPENAI_API_KEY"]
delete process.env["AWS_ACCESS_KEY_ID"]
delete process.env["AWS_PROFILE"]
delete process.env["AWS_REGION"]
delete process.env["AWS_BEARER_TOKEN_BEDROCK"]
delete process.env["OPENROUTER_API_KEY"]
delete process.env["LLM_API_KEY"]
delete process.env["LLM_PROVIDER"]
delete process.env["LLM_GATEWAY_API_KEY"]
delete process.env["GROQ_API_KEY"]
delete process.env["MISTRAL_API_KEY"]
delete process.env["PERPLEXITY_API_KEY"]
delete process.env["TOGETHER_API_KEY"]
delete process.env["XAI_API_KEY"]
delete process.env["DEEPSEEK_API_KEY"]
delete process.env["FIREWORKS_API_KEY"]
delete process.env["CEREBRAS_API_KEY"]
delete process.env["SAMBANOVA_API_KEY"]
delete process.env["OPENCODE_SERVER_PASSWORD"]
delete process.env["OPENCODE_SERVER_USERNAME"]
delete process.env["OPENCODE_EXPERIMENTAL"]
delete process.env["OPENCODE_ENABLE_EXPERIMENTAL_MODELS"]
delete process.env["OTEL_EXPORTER_OTLP_ENDPOINT"]
delete process.env["OTEL_EXPORTER_OTLP_HEADERS"]
delete process.env["OTEL_RESOURCE_ATTRIBUTES"]

// Use in-memory sqlite
process.env["OPENCODE_DB"] = ":memory:"

// Now safe to import from src/
const { Log } = await import("@opencode-ai/core/util/log")
const { initProjectors } = await import("../src/server/projectors")

void Log.init({
  print: false,
  dev: true,
  level: "DEBUG",
})

initProjectors()

// ── Provider egress guard ──
// A test must never spend credits, depend on a live model, or fail because a
// provider rate limit was hit. This mirrors the Python suite's guard: the
// known provider hosts are blocked unless a test explicitly opts in with
// ARGUS_TEST_ALLOW_LIVE_LLM=1. Everything else (localhost fixtures, the
// opencode test server) keeps working.
const LIVE_LLM_HOSTS = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "openrouter.ai",
  "api.groq.com",
  "api.mistral.ai",
  "api.together.xyz",
  "api.deepseek.com",
  "opencode.ai",
] as const

if (process.env["ARGUS_TEST_ALLOW_LIVE_LLM"] !== "1") {
  const realFetch = globalThis.fetch
  globalThis.fetch = (async (input: any, init?: any) => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.href : input?.url
    let host = ""
    try {
      host = new URL(url).hostname.toLowerCase()
    } catch {
      /* not a URL: let fetch report it */
    }
    if (LIVE_LLM_HOSTS.some((blocked) => host === blocked || host.endsWith(`.${blocked}`))) {
      throw new Error(
        `test reached the live model provider ${host}: mock the client, or set ARGUS_TEST_ALLOW_LIVE_LLM=1`,
      )
    }
    return realFetch(input, init)
  }) as typeof fetch
}
