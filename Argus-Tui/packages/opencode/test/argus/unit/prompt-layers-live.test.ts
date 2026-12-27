/**
 * LIVE CHECK 4 — corrective pass.
 *
 * Launches every major agent role through the real Agent layer, composes the
 * prompt the runtime will actually assemble (delegation depth and budget from the
 * real DelegationAuthority, not a session-tree walk), and then enforces one permitted and one
 * denied operation against the real permission evaluator — not against the
 * helper that generated the prompt text. The prompt's statements are compared
 * with the evaluator's independent verdict.
 *
 * Run explicitly (this is the live runtime check, not a unit test):
 *   bun test test/argus/unit/prompt-layers-live.test.ts --timeout 90000
 */
import { describe, expect } from "bun:test"
import { Effect, Layer } from "effect"
import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Agent } from "../../../src/agent/agent"
import { Session } from "../../../src/session/session"
import { Permission } from "../../../src/permission"
import {
  ARGUS_PROMPT_VERSION,
  composeArgusInstructions,
  effectiveSurface,
} from "../../../src/argus/prompt/contract"
import { testEffect } from "../../lib/effect"

const it = testEffect(Layer.mergeAll(Agent.defaultLayer, Session.defaultLayer))

// Every registered Argus role, including vuln-scan (omitted before).
const ROLES = [
  "authority-coordinator",
  "attacker",
  "recon",
  "vuln-scan",
  "verifier",
  "code-refactor",
  "reporter",
] as const

/** What the runtime permission evaluator independently decides for a tool. */
function runtimeVerdict(rules: PermissionV1.Ruleset, tool: string): "allow" | "ask" | "deny" {
  return Permission.evaluate(tool, "*", rules).action
}

describe("LIVE CHECK 4 — role operating contracts and enforcement", () => {
  it.instance("every major role: prompt agrees with the runtime evaluator, and enforcement matches", () =>
    Effect.gen(function* () {
      const agents = yield* Agent.Service
      // A parent session to give the child a real, walked delegation depth.
      const sessions = yield* Session.Service
      const parent = yield* sessions.create({ title: "root" })
      const child = yield* sessions.create({ parentID: parent.id, title: "child" })

      for (const name of ROLES) {
        const role = yield* agents.get(name)
        expect(role, `agent ${name} is registered`).toBeDefined()

        // Effective ruleset for a child session (role rules + any session rules).
        const effective = Permission.merge(role.permission, [])

        const composed = composeArgusInstructions({
          role,
          rules: effective,
          runtime: {
            role: name,
            sessionID: String(child.id),
            engagementID: "ENG-live-1",
            target: "https://app.example.test",
            parentSessionID: String(parent.id),
            parentAgent: "authority-coordinator",
            depth: 1,
            remainingDelegation: 2,
          },
        })

        // Layers present and unique.
        expect(composed.split("## Argus core instructions").length - 1).toBe(1)
        expect(composed).toContain(`## Your role: ${name}`)
        expect(composed).toContain("## Runtime context")
        expect(composed).toContain(`Prompt version: ${ARGUS_PROMPT_VERSION}`)

        // Independent delegation check: the prompt statement equals the
        // evaluator's own verdict for `task`, not the helper that made the text.
        const delegateVerdict = runtimeVerdict(effective, "task")
        const promptAuthorises = composed.includes("you are authorised to delegate")
        if (promptAuthorises) expect(delegateVerdict, `${name} prompt claims delegation`).toBe("allow")
        if (composed.includes("NOT authorised to delegate")) expect(delegateVerdict).toBe("deny")

        // Surface counts are reproduced independently from the evaluator.
        const surface = effectiveSurface(effective)
        expect(surface.permitted.every((t) => runtimeVerdict(effective, t) === "allow")).toBe(true)
        expect(surface.denied.every((t) => runtimeVerdict(effective, t) === "deny")).toBe(true)

        // Enforce one permitted and one denied operation for each role.
        const permittedTool = surface.permitted.find((t) => t !== "task") ?? "read"
        expect(
          runtimeVerdict(effective, permittedTool),
          `${name}: permitted tool ${permittedTool} resolves to allow`,
        ).toBe("allow")
        // A role that has nothing denied (attacker) has no denied probe; the
        // check only runs where the evaluator actually denies a registry tool.
        const deniedTool = surface.denied.find((t) => t !== "*")
        if (deniedTool) {
          expect(
            runtimeVerdict(effective, deniedTool),
            `${name}: denied tool ${deniedTool} resolves to deny`,
          ).toBe("deny")
        } else {
          expect(surface.denied.length, `${name}: no denied tools`).toBe(0)
        }
      }
    }),
  )

  it.instance("delegation depth and budget come from the real DelegationAuthority, not a session walk", () =>
    Effect.gen(function* () {
      const { callCollaborationLifecycle, readDelegationCapacity } = yield* Effect.promise(
        () => import("../../../src/argus/engagement/collaboration-lifecycle"),
      )
      const { mkdtempSync, rmSync } = yield* Effect.promise(() => import("node:fs"))
      const { tmpdir } = yield* Effect.promise(() => import("node:os"))
      const { join } = yield* Effect.promise(() => import("node:path"))
      const { execFileSync } = yield* Effect.promise(() => import("node:child_process"))
      const { PROJECT_ROOT } = yield* Effect.promise(() => import("../../../src/argus/shared/path"))
      const { resolveTestPython } = yield* Effect.promise(() => import("./helpers/argus-python"))

      const dir = mkdtempSync(join(tmpdir(), "argus-m4-live-depth-"))
      const workers = join(PROJECT_ROOT, "argus-workers")
      const env: Record<string, string> = {
        ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => v !== undefined) as [string, string][]),
        ARGUS_COLLABORATION_DB: join(dir, "collab.db"),
        ARGUS_CONTINUITY_DB: join(dir, "journal.db"),
        ARGUS_RUN_DB: join(dir, "engagement.db"),
        ARGUS_DATA_DIR: join(dir, "data"),
        ARGUS_LOCAL_MODE: "1",
        ARGUS_DELEGATION_CONFIG: join(dir, "none.yaml"),
        ARGUS_DELEGATION_MAX_DEPTH: "3",
        ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
      }
      env.ARGUS_PYTHON = resolveTestPython(env, workers)
      // Snapshot the previous value of every ARGUS_* key this test will modify,
      // so finally can restore it exactly: put the old value back when there was
      // one, delete the key when it was originally absent.
      const modified = Object.keys(env).filter((key) => key.startsWith("ARGUS_"))
      const previous = new Map<string, string | undefined>(
        modified.map((key) => [key, process.env[key]]),
      )
      for (const key of modified) process.env[key] = env[key]
      try {
        const out = execFileSync(
          env.ARGUS_PYTHON,
          [join(workers, "tools", "run_engagement.py"), "--target", "https://app.example.test", "--json"],
          { cwd: workers, env, encoding: "utf-8" },
        )
        const engagement = String(JSON.parse(out).engagement_id)
        const rootSession = "live-root-session"
        const common = {
          engagement_id: engagement,
          parent_session_id: "live-root-parent",
          objective: "live depth probe",
          reason: "validation",
          execution_mode: "tui",
          agent: "authority-coordinator",
          task_type: "tui_task",
        }
        const registered = yield* Effect.promise(() =>
          callCollaborationLifecycle("register", { ...common, session_id: rootSession }, { env }),
        )
        expect(registered.success).toBe(true)
        const child = yield* Effect.promise(() =>
          callCollaborationLifecycle(
            "register",
            { ...common, parent_session_id: rootSession, objective: "child depth probe", session_id: "live-child-session" },
            { env },
          ),
        )
        expect(child.success).toBe(true)

        const childCapacity = yield* Effect.promise(() =>
          readDelegationCapacity(engagement, "live-child-session", { env }),
        )
        expect(childCapacity?.record_found).toBe(true)
        expect(childCapacity?.depth).toBe(2)
        expect(childCapacity?.remaining_depth).toBe(1)
        const composed = composeArgusInstructions({
          role: yield* Agent.Service.use((a) => a.get("authority-coordinator")),
          runtime: {
            role: "authority-coordinator",
            sessionID: "live-child-session",
            engagementID: engagement,
            depth: childCapacity!.depth ?? undefined,
            remainingDelegation: childCapacity!.remaining_depth ?? undefined,
            remainingDirectChildren: childCapacity!.remaining_direct_children,
            capacityState: "available",
            depthBasis: "record",
          },
        })
        expect(composed).toContain("Delegation depth: 2")
        expect(composed).toContain("Remaining delegation budget: 1")
      } finally {
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
        rmSync(dir, { recursive: true, force: true })
      }
    }),
  )
})
