/**
 * Milestone 1 — engagement identity, session binding and isolation.
 *
 * These tests exercise the real session-binding authority: the engagement for
 * a session comes from that session's own persisted binding
 * (`Session.metadata["argus.engagement"]`), validated against the Python
 * engagement store. The process-global run context, `ARGUS_ENGAGEMENT_ID` and
 * the on-disk `run-engagement.json` pointer are deliberately NOT identity
 * sources, so no test here injects them to establish an engagement.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  ENGAGEMENT_METADATA_KEY,
  bindSessionEngagement,
  childEngagementMetadata,
  ensureSessionBinding,
  isValidEngagementId,
  readEngagementBinding,
  resetSessionBindingCache,
  resolveSessionBinding,
  targetMismatchError,
  validateEngagementId,
  type EngagementBinding,
  type SessionBindingStore,
} from "../../../../src/argus/engagement/session-binding"
import {
  createRunEngagement,
  registerRunEngagement,
  resetRunEngagement,
} from "../../../../src/argus/engagement/run-context"
import { SessionID } from "../../../../src/session/schema"

let scratch: string
let previousSpecDb: string | undefined

beforeEach(() => {
  scratch = mkdtempSync(join(tmpdir(), "argus-m1-binding-"))
  previousSpecDb = process.env.ARGUS_SPEC_DB
  process.env.ARGUS_SPEC_DB = join(scratch, "assessments.db")
  resetSessionBindingCache()
  resetRunEngagement()
  delete process.env.ARGUS_ENGAGEMENT_ID
})

afterEach(() => {
  if (previousSpecDb === undefined) delete process.env.ARGUS_SPEC_DB
  else process.env.ARGUS_SPEC_DB = previousSpecDb
  delete process.env.ARGUS_ENGAGEMENT_ID
  resetSessionBindingCache()
  resetRunEngagement()
  rmSync(scratch, { recursive: true, force: true })
})

/** An in-memory Session store that mimics Session.metadata persistence. */
class FakeSessions implements SessionBindingStore {
  readonly rows = new Map<string, { metadata?: Record<string, unknown> }>()

  seed(id: string, metadata?: Record<string, unknown>) {
    this.rows.set(id, { metadata })
    return id
  }

  get(id: SessionID) {
    const row = this.rows.get(String(id))
    if (!row) return Effect.fail(new Error(`no such session ${id}`))
    return Effect.succeed(row)
  }

  setMetadata(input: { sessionID: SessionID; metadata: Record<string, any> }) {
    const row = this.rows.get(String(input.sessionID))
    if (!row) return Effect.fail(new Error(`no such session ${input.sessionID}`))
    row.metadata = input.metadata
    return Effect.succeed(void 0)
  }
}

function run<T>(effect: Effect.Effect<T, unknown>): Promise<T> {
  return Effect.runPromise(effect as Effect.Effect<T, never>)
}

describe("milestone 1 — engagement identity, session binding and isolation", () => {
  // 1. Ordinary conversation has no accidental engagement association.
  test("1. an ordinary session resolves to no engagement and no store is touched", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_ordinary") as SessionID
    const binding = await run(resolveSessionBinding(sessions, id))
    expect(binding).toBeUndefined()
    // No engagement store was opened as a side effect.
    expect(existsSync(process.env.ARGUS_SPEC_DB!)).toBe(false)
  })

  // 2. Starting a security engagement creates the correct association.
  test("2. opening a security engagement binds that engagement to the session", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_engage") as SessionID
    const binding = await run(ensureSessionBinding(sessions, id, "https://lab.example"))
    expect(binding.engagementId).toBeTruthy()
    expect(binding.target).toBe("https://lab.example")
    expect(binding.source).toBe("freeform")
    // The binding is persisted in the session's own metadata.
    const stored = readEngagementBinding(sessions.rows.get("ses_engage")?.metadata)
    expect(stored?.engagementId).toBe(binding.engagementId)
    // And it validates against the engagement store record.
    expect(await run(resolveSessionBinding(sessions, id))).toMatchObject({
      engagementId: binding.engagementId,
      target: "https://lab.example",
    })
  })

  test("2b. the BB Arena CTF lobby page cannot be bound as a target", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_lobby") as SessionID
    const refused = await run(
      ensureSessionBinding(sessions, id, "https://ctf.blackboxarena.ai/challenges").pipe(Effect.flip),
    )
    expect(refused.message).toContain("BB Arena CTF lobby")
    expect(refused.message).toContain("instance URL")
    // No binding was written and no engagement was opened.
    expect(readEngagementBinding(sessions.rows.get("ses_lobby")?.metadata)).toBeUndefined()
    expect(existsSync(process.env.ARGUS_SPEC_DB!)).toBe(false)
    // The live instance URL binds normally.
    const bound = await run(
      ensureSessionBinding(sessions, id, "https://0008b6099ba4a7c38272.ctfbox.net/"),
    )
    expect(bound.target).toBe("https://0008b6099ba4a7c38272.ctfbox.net/")
  })

  // 3. Two simultaneous sessions maintain different engagement identities.
  test("3. two sessions keep independent engagement identities", async () => {
    const sessions = new FakeSessions()
    const a = sessions.seed("ses_a") as SessionID
    const b = sessions.seed("ses_b") as SessionID
    const [ba, bb] = await Promise.all([
      run(ensureSessionBinding(sessions, a, "https://a.example")),
      run(ensureSessionBinding(sessions, b, "https://b.example")),
    ])
    expect(ba.engagementId).not.toBe(bb.engagementId)
    expect(ba.target).toBe("https://a.example")
    expect(bb.target).toBe("https://b.example")
    // Each session resolves only its own engagement.
    expect((await run(resolveSessionBinding(sessions, a)))?.engagementId).toBe(ba.engagementId)
    expect((await run(resolveSessionBinding(sessions, b)))?.engagementId).toBe(bb.engagementId)
  })

  test("3b. concurrent first requests for different targets never bind the wrong target", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_race") as SessionID
    const results = await Promise.allSettled([
      run(ensureSessionBinding(sessions, id, "https://race-a.example")),
      run(ensureSessionBinding(sessions, id, "https://race-b.example")),
    ])
    expect(results.filter((item) => item.status === "fulfilled")).toHaveLength(1)
    expect(results.filter((item) => item.status === "rejected")).toHaveLength(1)
    const stored = readEngagementBinding(sessions.rows.get("ses_race")?.metadata)
    expect(stored).toBeDefined()
    expect(["https://race-a.example", "https://race-b.example"]).toContain(stored!.target)
    const rejected = results.find((item) => item.status === "rejected") as PromiseRejectedResult
    expect(String(rejected.reason?.message ?? rejected.reason)).toMatch(
      /refusing to attribute target|bound to engagement/,
    )
  })

  // 4. A previous engagement cannot leak into a new session.
  test("4. a new session never inherits an old engagement via global/env/disk", async () => {
    const sessions = new FakeSessions()
    const first = sessions.seed("ses_first") as SessionID
    const created = await run(ensureSessionBinding(sessions, first, "https://old.example"))

    // Leave every legacy fallback populated after the first session is done.
    process.env.ARGUS_ENGAGEMENT_ID = created.engagementId
    mkdirSync(process.env.ARGUS_DATA_DIR ?? scratch, { recursive: true })
    writeFileSync(
      join(process.env.ARGUS_DATA_DIR ?? scratch, "run-engagement.json"),
      JSON.stringify({ target: "https://old.example", engagementId: created.engagementId }),
      "utf-8",
    )

    // A brand-new session has no binding of its own.
    const fresh = sessions.seed("ses_fresh") as SessionID
    const resolved = await run(resolveSessionBinding(sessions, fresh))
    expect(resolved).toBeUndefined()
    // Asking for an engagement without a target fails explicitly, it does not
    // fall back to the global/env/disk pointer.
    const refused = await run(ensureSessionBinding(sessions, fresh).pipe(Effect.flip))
    expect(refused.message).toContain("not bound to a security engagement")
  })

  // 5. A different target cannot silently inherit an unrelated engagement.
  test("5. a different target cannot reuse the session's engagement", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_target") as SessionID
    await run(ensureSessionBinding(sessions, id, "https://one.example"))
    const refused = await run(ensureSessionBinding(sessions, id, "https://two.example").pipe(Effect.flip))
    expect(refused.message).toContain("https://two.example")
    expect(refused.message).toContain("https://one.example")
    // targetMismatchError also refuses a mismatched invocation target.
    const stored = await run(resolveSessionBinding(sessions, id))
    expect(targetMismatchError(stored!, "https://two.example", "nuclei")).toContain("does not match")
    expect(targetMismatchError(stored!, "https://one.example", "nuclei")).toBeUndefined()
  })

  // 6. Child sessions receive the correct validated engagement.
  test("6. a child session carries its parent's validated engagement", async () => {
    const sessions = new FakeSessions()
    const parent = sessions.seed("ses_parent") as SessionID
    const parentBinding = await run(ensureSessionBinding(sessions, parent, "https://parent.example"))
    const childMetadata = childEngagementMetadata(parentBinding)
    const child = sessions.seed("ses_child", childMetadata) as SessionID
    const childBinding = await run(resolveSessionBinding(sessions, child))
    expect(childBinding?.engagementId).toBe(parentBinding.engagementId)
    expect(childBinding?.target).toBe("https://parent.example")
    expect(childBinding?.source).toBe("inherit")
  })

  // 7. Grandchildren receive the correct validated engagement.
  test("7. a grandchild carries the same validated engagement", async () => {
    const sessions = new FakeSessions()
    const parent = sessions.seed("ses_p") as SessionID
    const parentBinding = await run(ensureSessionBinding(sessions, parent, "https://chain.example"))
    const child = sessions.seed("ses_c", childEngagementMetadata(parentBinding)) as SessionID
    const childBinding = (await run(resolveSessionBinding(sessions, child)))!
    const grandchild = sessions.seed("ses_gc", childEngagementMetadata(childBinding)) as SessionID
    const grandchildBinding = await run(resolveSessionBinding(sessions, grandchild))
    expect(grandchildBinding?.engagementId).toBe(parentBinding.engagementId)
    expect(grandchildBinding?.target).toBe("https://chain.example")
  })

  // 8. Missing context prevents engagement-dependent operations.
  test("8. a session with no engagement fails explicitly", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_missing") as SessionID
    await expect(run(ensureSessionBinding(sessions, id))).rejects.toThrow(/not bound to a security engagement/)
  })

  // 9. Session resumption restores the correct engagement.
  test("9. a resumed session restores its persisted engagement", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_resume") as SessionID
    const original = await run(ensureSessionBinding(sessions, id, "https://resume.example"))

    // Simulate a process restart: new object graph, same persisted session row.
    resetSessionBindingCache()
    resetRunEngagement()
    delete process.env.ARGUS_ENGAGEMENT_ID
    const resumed = await run(resolveSessionBinding(sessions, id))
    expect(resumed?.engagementId).toBe(original.engagementId)
    expect(resumed?.target).toBe("https://resume.example")
  })

  // 10. Supported engagement-ID formats persist correctly.
  test("10. UUID and ENG-style ids are both accepted and canonicalised", async () => {
    const uuid = "4df99e49-5b78-4a2a-998d-37863b1ab9c4"
    expect(validateEngagementId(uuid.toUpperCase())).toBe(uuid)
    expect(validateEngagementId("ENG-abc-1")).toBe("ENG-abc-1")
    expect(isValidEngagementId("ENG-abc-1")).toBe(true)
    expect(isValidEngagementId(uuid)).toBe(true)
    expect(() => validateEngagementId("not-an-id")).toThrow()

    // A binding with an ENG-style id persists and resolves the same way.
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_eng") as SessionID
    const binding: EngagementBinding = {
      engagementId: "ENG-abc-1",
      target: "https://eng.example",
      boundAt: Date.now(),
      source: "assess",
    }
    await run(
      sessions.setMetadata({
        sessionID: id,
        metadata: { ...(sessions.rows.get("ses_eng")?.metadata ?? {}), [ENGAGEMENT_METADATA_KEY]: binding },
      }),
    )
    const stored = readEngagementBinding(sessions.rows.get("ses_eng")?.metadata)
    expect(stored?.engagementId).toBe("ENG-abc-1")
    expect(stored?.source).toBe("assess")
  })

  // 14. ENG-style ids resolve through the real Python-store lookup path, not
  // just format validation.
  test("14. an ENG-style id created by /assess binds through the real store lookup", async () => {
    const engagementId = "ENG-mz9x1a2b-9"
    const registered = registerRunEngagement(engagementId, "https://assess-eng.example")
    expect(registered.ok).toBe(true)

    const sessions = new FakeSessions()
    const id = sessions.seed("ses_eng_real") as SessionID
    const bound = await run(
      bindSessionEngagement(sessions, id, {
        engagementId,
        target: "https://assess-eng.example",
        source: "assess",
      }),
    )
    expect(bound.engagementId).toBe(engagementId)

    resetSessionBindingCache()
    const resolved = await run(resolveSessionBinding(sessions, id))
    expect(resolved?.engagementId).toBe(engagementId)
    expect(resolved?.target).toBe("https://assess-eng.example")
  })

  test("a session cannot be silently rebound to a different engagement", async () => {
    const sessions = new FakeSessions()
    const id = sessions.seed("ses_rebind") as SessionID
    const first = await run(ensureSessionBinding(sessions, id, "https://first.example"))
    const second = createRunEngagement("https://second.example")
    expect(second).toBeDefined()
    const refused = await run(
      bindSessionEngagement(sessions, id, {
        engagementId: second!.engagementId,
        target: second!.target,
        source: "resume",
      }).pipe(Effect.flip),
    )
    expect(refused.message).toContain("already bound")
    expect((await run(resolveSessionBinding(sessions, id)))?.engagementId).toBe(first.engagementId)
  })

  // R14 — a caller-supplied target must never substitute for a missing
  // authoritative store target.
  test("R14. an engagement with no stored target cannot be bound using a caller-supplied target", async () => {
    const { Database } = await import("bun:sqlite")
    const db = new Database(process.env.ARGUS_SPEC_DB!)
    db.run(
      "CREATE TABLE IF NOT EXISTS engagements (id TEXT PRIMARY KEY, org_id TEXT, target TEXT, target_url TEXT, status TEXT, scan_type TEXT, created_at TEXT)",
    )
    db.run("INSERT OR REPLACE INTO engagements (id, org_id, target, target_url) VALUES (?, 'local', '', '')", [
      "ENG-notarget-1",
    ])
    db.close()

    const sessions = new FakeSessions()
    const id = sessions.seed("ses_notarget") as SessionID
    const refused = await run(
      bindSessionEngagement(sessions, id, {
        engagementId: "ENG-notarget-1",
        target: "https://any-target.example",
        source: "freeform",
      }).pipe(Effect.flip),
    )
    expect(refused.message).toMatch(/no recorded target|caller-supplied target/i)
    // Nothing was persisted and nothing was cached as a positive verdict.
    expect(readEngagementBinding(sessions.rows.get("ses_notarget")?.metadata)).toBeUndefined()
    const probe = await run(resolveSessionBinding(sessions, id))
    expect(probe).toBeUndefined()
  })

  test("a binding whose engagement does not exist in the store is refused", async () => {
    const sessions = new FakeSessions()
    const binding: EngagementBinding = {
      engagementId: "4df99e49-5b78-4a2a-998d-37863b1ab9c4",
      target: "https://ghost.example",
      boundAt: Date.now(),
      source: "freeform",
    }
    const id = sessions.seed("ses_ghost", { [ENGAGEMENT_METADATA_KEY]: binding }) as SessionID
    const refused = await run(resolveSessionBinding(sessions, id).pipe(Effect.flip))
    expect(refused.message).toContain("does not exist in the store")
  })
})
