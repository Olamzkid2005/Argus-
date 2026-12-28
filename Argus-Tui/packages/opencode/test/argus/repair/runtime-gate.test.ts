/**
 * Milestone 5 — the repair boundary through the real Session service (AC5.3, AC5.7).
 *
 * enforceRepairBoundary() is exactly what session/tools.ts calls before a tool
 * executes. Here a real Session row carries the repair binding, and the gate is
 * proven to refuse before the operation runs.
 */
import { describe, expect } from "bun:test"
import { Effect, Exit } from "effect"
import { Session } from "../../../src/session/session"
import { REPAIR_METADATA_KEY, enforceRepairBoundary, type RepairBinding } from "../../../src/argus/repair/boundary"
import { testEffect } from "../../lib/effect"

const it = testEffect(Session.defaultLayer)

const binding: RepairBinding = {
  repairId: "repair-rt1",
  worktree: "/tmp/argus-rt-worktree",
  branch: "repair/repair-rt1",
  repo: "/tmp/argus-rt-repo",
  protectedRoot: "/tmp/argus-rt-repo",
}

describe("milestone 5 — repair boundary via the real Session service", () => {
  it.instance("a repair-bound session is refused an integrating git command and an out-of-tree write", () =>
    Effect.gen(function* () {
      const sessions = yield* Session.Service
      const repair = yield* sessions.create({
        title: "repair-session",
        metadata: { [REPAIR_METADATA_KEY]: binding },
      })
      // An integrating git command is refused.
      const push = yield* enforceRepairBoundary(sessions, repair.id, "bash", {
        command: "git push origin repair/repair-rt1",
      }).pipe(Effect.exit)
      expect(Exit.isFailure(push)).toBe(true)
      if (Exit.isFailure(push)) expect(String(push.cause)).toContain("repair-boundary:git_integration")

      // A write outside the worktree is refused.
      const write = yield* enforceRepairBoundary(sessions, repair.id, "write", {
        filePath: "/tmp/argus-rt-repo/app.ts",
      }).pipe(Effect.exit)
      expect(Exit.isFailure(write)).toBe(true)
      if (Exit.isFailure(write)) expect(String(write.cause)).toContain("repair-boundary:protected_tree")

      // A normal repair command inside the worktree is allowed.
      const ok = yield* enforceRepairBoundary(sessions, repair.id, "bash", {
        command: "git commit -m fix",
        workdir: "/tmp/argus-rt-worktree",
      }).pipe(Effect.exit)
      expect(Exit.isSuccess(ok)).toBe(true)
    }),
  )

  it.instance("an ordinary session (no repair binding) is not gated", () =>
    Effect.gen(function* () {
      const sessions = yield* Session.Service
      const plain = yield* sessions.create({ title: "ordinary" })
      const push = yield* enforceRepairBoundary(sessions, plain.id, "bash", {
        command: "git push origin main",
      }).pipe(Effect.exit)
      expect(Exit.isSuccess(push)).toBe(true)
    }),
  )
})
