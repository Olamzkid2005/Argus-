import { PermissionV1 } from "@opencode-ai/core/v1/permission"
/**
 * Reproducer for opencode issue #26514:
 *
 * In Plan Mode (the `plan` agent), the main agent's edit/write tools are
 * blocked by the plan agent's permission ruleset (`edit: { "*": "deny" }`).
 * However, when the plan agent spawns a subagent via the `task` tool, the
 * subagent retains full file modification capabilities — a security bypass.
 *
 * This test replicates the permission ruleset that would govern a
 * `general` subagent when launched from a `plan` parent session, mirroring
 * the logic in `src/tool/task.ts` (filtered parent permissions ++ runtime
 * subagent agent permissions, evaluated as in `session/prompt.ts`).
 *
 * The expected (secure) behavior is that the subagent inherits the plan
 * mode read-only restriction and `edit`/`write` resolve to `deny`. On
 * origin/dev this assertion fails because the parent **agent** permissions
 * are not propagated to the subagent — only the parent **session**
 * permissions are passed through, and Plan Mode's restrictions live on the
 * agent, not the session.
 */
import { expect } from "bun:test"
import { Effect } from "effect"
import { Agent } from "../../src/agent/agent"
import { deriveSubagentSessionPermission } from "../../src/agent/subagent-permissions"
import { effectiveToolAuthorization } from "../../src/tool/task"
import { Permission } from "../../src/permission"
import { testEffect } from "../lib/effect"

const it = testEffect(Agent.defaultLayer)

function testAgent(input: {
  name: string
  mode: Agent.Info["mode"]
  permission: Parameters<typeof Permission.fromConfig>[0]
}) {
  return {
    name: input.name,
    mode: input.mode,
    permission: Permission.fromConfig(input.permission),
    options: {},
  } satisfies Agent.Info
}

// `deriveSubagentSessionPermission` is imported from production. The test
// exercises the actual helper that task.ts uses to build the subagent's
// session permission, so any regression in that helper trips this test.

it.instance("[#26514] subagent spawned from plan mode inherits read-only restriction (edit denied)", () =>
  Effect.gen(function* () {
    const planAgent = yield* Agent.use.get("plan")
    const generalAgent = yield* Agent.use.get("general")

    expect(planAgent).toBeDefined()
    expect(generalAgent).toBeDefined()
    // Sanity: the plan agent itself blocks edit. (Note: `write` and
    // `apply_patch` route through the `edit` permission at the runtime
    // tool layer — see Permission.disabled / EDIT_TOOLS.)
    expect(Permission.evaluate("edit", "/some/file.ts", planAgent!.permission).action).toBe("deny")

    // Simulate the plan-mode parent session: in real flow the plan
    // session's `permission` field is empty (Plan Mode lives on the agent
    // ruleset, not the session). So we pass [] through as the parent
    // session permission, exactly like the actual code path.
    const parentSessionPermission: PermissionV1.Ruleset = []

    const subagentSessionPermission = deriveSubagentSessionPermission({
      parentSessionPermission,
      parentAgent: planAgent,
      subagent: generalAgent!,
    })

    // Mirror the runtime evaluation in session/prompt.ts (~line 410, 639):
    //   ruleset: Permission.merge(agent.permission, session.permission ?? [])
    const effective = Permission.merge(generalAgent!.permission, subagentSessionPermission)

    expect(Permission.evaluate("edit", "/some/file.ts", effective).action).toBe("deny")
    expect(Permission.evaluate("edit", "/another/path/index.tsx", effective).action).toBe("deny")
  }),
)

it.instance("[#26514] explore subagent launched from plan mode also stays read-only", () =>
  // Sibling check: even though `explore` is intrinsically read-only, the
  // bug surface is the same. Including this case to document that the fix
  // should propagate the parent **agent** permissions, not just deny edit
  // when the subagent happens to already deny it.
  Effect.gen(function* () {
    const planAgent = yield* Agent.use.get("plan")
    const explore = yield* Agent.use.get("explore")
    expect(planAgent).toBeDefined()
    expect(explore).toBeDefined()

    const parentSessionPermission: PermissionV1.Ruleset = []
    const subagentSessionPermission = deriveSubagentSessionPermission({
      parentSessionPermission,
      parentAgent: planAgent,
      subagent: explore!,
    })
    const effective = Permission.merge(explore!.permission, subagentSessionPermission)

    // Already deny — sanity check.
    expect(Permission.evaluate("edit", "/x.ts", effective).action).toBe("deny")
  }),
)

it.instance(
  "[#26514] custom user subagent launched from plan mode bypasses Plan Mode read-only",
  // The most damaging case: a user-defined subagent with default
  // permissions (allow-by-default, like `general`). The subagent must NOT
  // be able to edit when the parent agent is `plan`.
  () =>
    Effect.gen(function* () {
      const planAgent = yield* Agent.use.get("plan")
      const my = yield* Agent.use.get("my_subagent")
      expect(planAgent).toBeDefined()
      expect(my).toBeDefined()

      const parentSessionPermission: PermissionV1.Ruleset = []
      const subagentSessionPermission = deriveSubagentSessionPermission({
        parentSessionPermission,
        parentAgent: planAgent,
        subagent: my!,
      })
      const effective = Permission.merge(my!.permission, subagentSessionPermission)

      // BUG: on origin/dev edit resolves to "allow" because the plan
      // agent's `edit: deny *` rule never reaches the subagent.
      expect(Permission.evaluate("edit", "/some/file.ts", effective).action).toBe("deny")
    }),
  {
    config: {
      agent: {
        my_subagent: {
          description: "A user-defined subagent",
          mode: "subagent",
        },
      },
    },
  },
)

it.effect("[#26700] controller self-restrictions do not erase executor permissions", () =>
  Effect.sync(() => {
    const controller = testAgent({
      name: "controller",
      mode: "primary",
      permission: {
        "*": "deny",
        read: "deny",
        bash: "deny",
        task: {
          "*": "deny",
          executor: "allow",
        },
        edit: "deny",
        write: "deny",
      },
    })
    const executor = testAgent({
      name: "executor",
      mode: "subagent",
      permission: {
        "*": "deny",
        read: "allow",
        bash: "allow",
        task: {
          "*": "deny",
          worker: "allow",
        },
        edit: "deny",
        write: "deny",
      },
    })

    const effective = Permission.merge(
      executor.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: executor,
      }),
    )

    expect(Permission.evaluate("read", "README.md", effective).action).toBe("allow")
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
    expect(Permission.evaluate("task", "worker", effective).action).toBe("allow")
    expect(Permission.evaluate("task", "other", effective).action).toBe("deny")
    expect(Permission.disabled(["edit", "write", "apply_patch"], effective)).toEqual(
      new Set(["edit", "write", "apply_patch"]),
    )
  }),
)

it.effect("subagent inherits parent session deny rules as hard runtime ceilings", () =>
  Effect.sync(() => {
    const executor = testAgent({
      name: "executor",
      mode: "subagent",
      permission: {
        bash: "allow",
      },
    })
    const effective = Permission.merge(
      executor.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: Permission.fromConfig({ bash: "deny" }),
        parentAgent: undefined,
        subagent: executor,
      }),
    )

    expect(Permission.evaluate("bash", "git status", effective).action).toBe("deny")
  }),
)

it.instance("R20. subagent inherits the parent session's explicit bash:ask approval requirement", () =>
  Effect.gen(function* () {
    const general = yield* Agent.use.get("general")
    expect(general).toBeDefined()
    // Sanity: the general agent's own ruleset allows bash outright.
    expect(Permission.evaluate("bash", "*", general!.permission).action).toBe("allow")

    const parentSession = Permission.fromConfig({
      "*": "allow",
      bash: "ask",
    })
    const derived = deriveSubagentSessionPermission({
      parentSessionPermission: parentSession,
      parentAgent: general,
      subagent: general!,
    })
    // Effective permission exactly as session/tools.ts computes it.
    const effective = Permission.merge(general!.permission, derived)
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("ask")
    // An unrelated tool is still allowed by the agent default.
    expect(Permission.evaluate("read", "*", effective).action).toBe("allow")
  }),
)

it.instance("R20. a parent pattern-scoped ask rule survives with its pattern intact", () =>
  Effect.gen(function* () {
    const general = yield* Agent.use.get("general")
    const parentSession = Permission.fromConfig({
      "*": "allow",
      bash: { "git *": "ask" },
    })
    const derived = deriveSubagentSessionPermission({
      parentSessionPermission: parentSession,
      parentAgent: general,
      subagent: general!,
    })
    const effective = Permission.merge(general!.permission, derived)
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("ask")
    expect(Permission.evaluate("bash", "ls", effective).action).toBe("allow")
  }),
)

// ── Milestone 2 (AC2.2, AC2.3, AC2.8) ─────────────────────────────────────
// The security roles carry explicit delegation grants. These tests use the
// production derivation helper, so a regression in either the role roster or
// the helper trips them.

it.instance("AC2.8/AC2.2. an attacker child has the delegation grant and cannot widen past a parent deny", () =>
  Effect.gen(function* () {
    const attacker = yield* Agent.use.get("attacker")
    expect(attacker).toBeDefined()
    // The attacker role carries an explicit `task` grant (milestone 2).
    expect(attacker!.permission.some((rule) => rule.permission === "task")).toBe(true)

    const parentSession = Permission.fromConfig({ sqlmap: "deny" })
    const effective = Permission.merge(
      attacker!.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: parentSession,
        parentAgent: undefined,
        subagent: attacker!,
      }),
    )
    // The parent's deny is a ceiling the child cannot lift.
    expect(Permission.evaluate("sqlmap", "*", effective).action).toBe("deny")
    // Other offensive tools and delegation stay available to the attacker.
    expect(Permission.evaluate("hydra", "*", effective).action).toBe("allow")
    expect(Permission.evaluate("task", "*", effective).action).toBe("allow")
  }),
)

it.instance("AC2.3/AC2.8. a recon child keeps its role deny: no delegation and no active scanners", () =>
  Effect.gen(function* () {
    const recon = yield* Agent.use.get("recon")
    expect(recon).toBeDefined()
    const effective = Permission.merge(
      recon!.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: undefined,
        subagent: recon!,
      }),
    )
    expect(Permission.evaluate("task", "*", effective).action).toBe("deny")
    expect(Permission.evaluate("sqlmap", "*", effective).action).toBe("deny")
    expect(Permission.evaluate("hydra", "*", effective).action).toBe("deny")
    // Passive recon tools stay inside the role.
    expect(Permission.evaluate("httpx", "*", effective).action).toBe("allow")
  }),
)

// ── Milestone 2 corrective (F1) ───────────────────────────────────────────
// The derivation must forward ALL parent agent restrictions, not just `edit`
// denies. A parent role that asks before a tool or denies a scoped command
// must not lose that restriction when it spawns a child.

it.instance("F1. parent agent deny and ask rules survive into the child ruleset", () =>
  Effect.gen(function* () {
    const general = yield* Agent.use.get("general")
    expect(general).toBeDefined()

    const parentAgent = testAgent({
      name: "restrictive-parent",
      mode: "primary",
      permission: { "*": "allow", webfetch: "ask", bash: { "git push *": "deny" } },
    })

    const derived = deriveSubagentSessionPermission({
      parentSessionPermission: [],
      parentAgent: parentAgent as unknown as Agent.Info,
      subagent: general!,
    })
    const effective = Permission.merge(general!.permission, derived)

    // Parent ask is forwarded, so the child still asks before fetching.
    expect(Permission.evaluate("webfetch", "*", effective).action).toBe("ask")
    // Parent pattern-scoped deny is forwarded with its pattern.
    expect(Permission.evaluate("bash", "git push origin main", effective).action).toBe("deny")
    // The pattern does not widen into an unrelated command.
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
    // Only restrictions are copied: an unrestricted tool stays unrestricted.
    expect(Permission.evaluate("write", "/tmp/x.ts", effective).action).toBe("allow")
  }),
)

// ── Milestone 2 corrective 2 (F1) ─────────────────────────────────────────
// The exemption for the #26700 contract must be specific to the child ROLE's
// own declared permissions. The built-in defaults every agent inherits
// (`"*": "allow"`, `read: "allow"`, ...) are not a role grant, and a
// pattern-scoped parent restriction is never exempt.

it.instance("F1. a restricted coordinator's wildcard deny is not erased by the general child's built-in defaults", () =>
  Effect.gen(function* () {
    const general = yield* Agent.use.get("general")
    expect(general).toBeDefined()
    const controller = testAgent({
      name: "restricted-coordinator",
      mode: "primary",
      permission: { "*": "deny", task: { general: "allow" } },
    })
    const effective = Permission.merge(
      general!.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: general!,
      }),
    )
    // general's own role declares only `todowrite: deny`; its `read: allow`
    // and `"*": allow` come from the shared defaults and must not count as an
    // explicit grant.
    expect(Permission.evaluate("read", "README.md", effective).action).toBe("deny")
    expect(Permission.evaluate("grep", "*", effective).action).toBe("deny")
    expect(Permission.evaluate("bash", "ls", effective).action).toBe("deny")
    expect(Permission.evaluate("edit", "/x.ts", effective).action).toBe("deny")
  }),
)

it.instance("F1. a parent pattern-scoped bash deny survives even when the explore child's role allows bash", () =>
  Effect.gen(function* () {
    const explore = yield* Agent.use.get("explore")
    expect(explore).toBeDefined()
    // Sanity: the explore role itself allows bash.
    expect(Permission.evaluate("bash", "ls", explore!.permission).action).toBe("allow")
    const controller = testAgent({
      name: "restricted-coordinator",
      mode: "primary",
      permission: { "*": "allow", bash: { "git push *": "deny" } },
    })
    const effective = Permission.merge(
      explore!.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: explore!,
      }),
    )
    // The parent's narrower command policy is not cancelled by the child
    // role's broader bash allow.
    expect(Permission.evaluate("bash", "git push origin main", effective).action).toBe("deny")
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
  }),
)

it.instance("F1/#26700. a controller's self-restriction does not erase a real child role's declared grants", () =>
  Effect.gen(function* () {
    const attacker = yield* Agent.use.get("attacker")
    expect(attacker).toBeDefined()
    const controller = testAgent({
      name: "controller",
      mode: "primary",
      permission: {
        "*": "deny",
        read: "deny",
        bash: "deny",
        task: { "*": "deny", attacker: "allow" },
      },
    })
    const effective = Permission.merge(
      attacker!.permission,
      deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: attacker!,
      }),
    )
    // attacker's role itself declares `"*": "allow"` and `task: "allow"`,
    // so the controller's own tool belt does not erase them.
    expect(Permission.evaluate("read", "README.md", effective).action).toBe("allow")
    expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
    expect(Permission.evaluate("task", "*", effective).action).toBe("allow")
  }),
)

// ── Milestone 2 corrective 3 (F1 wildcard edge case) ──────────────────────
// A custom child built on the normal defaults declares one named grant. That
// single grant must NOT drop the parent's `"*": "deny"` wholesale: only the
// named tools the role declares survive, everything else stays denied.

it.instance(
  "F1. one named role grant does not remove a parent's wildcard deny (limited executor with defaults)",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("limited-executor")
      expect(child).toBeDefined()
      // Sanity: the merged ruleset still carries the shared `"*": "allow"` default.
      expect(child!.permission.some((rule) => rule.permission === "*" && rule.action === "allow")).toBe(true)
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { "*": "deny", task: { "limited-executor": "allow" } },
      })
      const effective = Permission.merge(
        child!.permission,
        deriveSubagentSessionPermission({
          parentSessionPermission: [],
          parentAgent: controller,
          subagent: child!,
        }),
      )
      // The declared tool survives the parent wildcard deny...
      expect(Permission.evaluate("httpx", "*", effective).action).toBe("allow")
      expect(Permission.evaluate("task", "*", effective).action).toBe("allow")
      // ...and nothing else comes back through the inherited `*: allow`.
      expect(Permission.evaluate("read", "README.md", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "ls", effective).action).toBe("deny")
      expect(Permission.evaluate("edit", "/x.ts", effective).action).toBe("deny")
      expect(Permission.evaluate("sqlmap", "*", effective).action).toBe("deny")
      expect(Permission.disabled(["edit", "write", "apply_patch"], effective)).toEqual(
        new Set(["edit", "write", "apply_patch"]),
      )
    }),
  {
    config: {
      agent: {
        "limited-executor": {
          description: "Executor with a single named tool grant",
          mode: "subagent",
          permission: { httpx: "allow", task: "allow" },
        },
      },
    },
  },
)

it.instance(
  "F1. a pattern-scoped child grant does not survive a parent wildcard deny as a full tool",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("pattern-grant-executor")
      expect(child).toBeDefined()
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { "*": "deny", task: { "pattern-grant-executor": "allow" } },
      })
      const effective = Permission.merge(
        child!.permission,
        deriveSubagentSessionPermission({
          parentSessionPermission: [],
          parentAgent: controller,
          subagent: child!,
        }),
      )
      // The pattern grant keeps its pattern: matching commands survive, but
      // bash never becomes a whole-tool grant and nothing else comes back.
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      expect(Permission.evaluate("read", "README.md", effective).action).toBe("deny")
    }),
  {
    config: {
      agent: {
        "pattern-grant-executor": {
          description: "Executor with a pattern-scoped bash grant",
          mode: "subagent",
          permission: { bash: { "git *": "allow" } },
        },
      },
    },
  },
)

it.instance(
  "F1-A. a pattern-scoped child grant does not exempt a parent whole-tool bash deny",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("pattern-grant-executor")
      expect(child).toBeDefined()
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { bash: "deny" },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      // The child's declared pattern keeps working...
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      // ...but everything outside it falls through to the parent's deny, not
      // to the inherited `*: allow` default.
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      // F3: bash is not persisted as a whole-tool grant.
      const grant = effectiveToolAuthorization(child!.permission, derived, ["bash", "read", "glob"])
      expect(grant).not.toContain("bash")
      expect(grant).not.toContain("*")
      expect(grant).toContain("read")
    }),
  {
    config: {
      agent: {
        "pattern-grant-executor": {
          description: "Executor with a pattern-scoped bash grant",
          mode: "subagent",
          permission: { bash: { "git *": "allow" } },
        },
      },
    },
  },
)

it.instance(
  "F1-B. a built-in role's allow overridden by a configured deny is not restated as a grant",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("vuln-scan")
      expect(child).toBeDefined()
      // Sanity: the configured `bash: deny` follows the built-in `bash: allow`
      // and wins in the role's own ruleset.
      expect(Permission.evaluate("bash", "ls", child!.permission).action).toBe("deny")
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { "*": "deny", task: { "vuln-scan": "allow" } },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      // The role's configured bash denial must survive the parent wildcard
      // deny being forwarded and the role's other grants being restated.
      expect(Permission.evaluate("bash", "ls", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      // The role's still-effective grants survive.
      expect(Permission.evaluate("read", "README.md", effective).action).toBe("allow")
      expect(Permission.evaluate("grep", "*", effective).action).toBe("allow")
      // F3: the persisted grant records read/grep but never bash or `*`.
      const grant = effectiveToolAuthorization(child!.permission, derived, ["bash", "read", "grep", "sqlmap"])
      expect(grant).not.toContain("bash")
      expect(grant).not.toContain("*")
      expect(grant).toContain("read")
      expect(grant).toContain("grep")
    }),
  {
    config: {
      agent: {
        "vuln-scan": {
          permission: { bash: "deny" },
        },
      },
    },
  },
)

// ── Milestone 2 corrective 5 (F1-B overlapping patterns) ──────────────────
// Restating each role allow on its own is not enough: a later, narrower role
// deny or ask does not match the allow's literal pattern string, yet it must
// still bound the restated allow.

it.instance(
  "F1-B. overlapping role patterns keep the later narrower deny after restatement",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("overlap-grant-executor")
      expect(child).toBeDefined()
      // Sanity: the role's own rules allow git status and deny git push.
      expect(Permission.evaluate("bash", "git status", child!.permission).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", child!.permission).action).toBe("deny")
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { bash: "deny" },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      // The parent's whole-tool bash deny is forwarded, then the role's rules
      // replay in order: the broad allow keeps git status, and the later
      // narrower deny still covers git push origin.
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", effective).action).toBe("deny")
      // Nothing outside the role's declared patterns comes back.
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      // F3: bash is not persisted as a whole-tool grant.
      const grant = effectiveToolAuthorization(child!.permission, derived, ["bash", "read", "glob"])
      expect(grant).not.toContain("bash")
      expect(grant).not.toContain("*")
      expect(grant).toContain("read")
    }),
  {
    config: {
      agent: {
        "overlap-grant-executor": {
          description: "Executor with overlapping bash allow and deny patterns",
          mode: "subagent",
          permission: { bash: { "git *": "allow", "git push *": "deny" } },
        },
      },
    },
  },
)

it.instance(
  "F1-B. overlapping role patterns keep a later narrower ask after restatement",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("overlap-ask-executor")
      expect(child).toBeDefined()
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { bash: "deny" },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", effective).action).toBe("ask")
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
    }),
  {
    config: {
      agent: {
        "overlap-ask-executor": {
          description: "Executor with overlapping bash allow and ask patterns",
          mode: "subagent",
          permission: { bash: { "git *": "allow", "git push *": "ask" } },
        },
      },
    },
  },
)

// ── Milestone 2 corrective 6 (F1-B wildcard permission names) ─────────────
// The permission evaluator matches the permission key with Wildcard.match, so
// a role rule named `ba*` applies to `bash`. The replay must include such a
// rule in its original order, scoped to the affected tool.

it.instance(
  "F1-B. a wildcard permission-name deny still bounds a restated bash allow",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("wildcard-name-deny-executor")
      expect(child).toBeDefined()
      // Sanity: the role's own rules allow git status and deny git push.
      expect(Permission.evaluate("bash", "git status", child!.permission).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", child!.permission).action).toBe("deny")
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { bash: "deny" },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", effective).action).toBe("deny")
      // Unrelated commands stay denied.
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "ls", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      // The persisted grant is not unrestricted and never records the
      // wildcard permission pattern as a tool id.
      const grant = effectiveToolAuthorization(child!.permission, derived, ["bash", "read", "glob"])
      expect(grant).not.toContain("bash")
      expect(grant).not.toContain("ba*")
      expect(grant).not.toContain("*")
      expect(grant).toContain("read")
    }),
  {
    config: {
      agent: {
        "wildcard-name-deny-executor": {
          description: "Executor with bash allow and a wildcard-name deny",
          mode: "subagent",
          permission: {
            bash: { "git *": "allow" },
            "ba*": { "git push *": "deny" },
          },
        },
      },
    },
  },
)

it.instance(
  "F1-B. a wildcard permission-name ask still bounds a restated bash allow",
  () =>
    Effect.gen(function* () {
      const child = yield* Agent.use.get("wildcard-name-ask-executor")
      expect(child).toBeDefined()
      expect(Permission.evaluate("bash", "git status", child!.permission).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", child!.permission).action).toBe("ask")
      const controller = testAgent({
        name: "restricted-coordinator",
        mode: "primary",
        permission: { bash: "deny" },
      })
      const derived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: controller,
        subagent: child!,
      })
      const effective = Permission.merge(child!.permission, derived)
      expect(Permission.evaluate("bash", "git status", effective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", effective).action).toBe("ask")
      expect(Permission.evaluate("bash", "rm -rf /", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "ls", effective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", effective).action).toBe("deny")
      const grant = effectiveToolAuthorization(child!.permission, derived, ["bash", "read", "glob"])
      expect(grant).not.toContain("bash")
      expect(grant).not.toContain("ba*")
      expect(grant).not.toContain("*")
      expect(grant).toContain("read")
    }),
  {
    config: {
      agent: {
        "wildcard-name-ask-executor": {
          description: "Executor with bash allow and a wildcard-name ask",
          mode: "subagent",
          permission: {
            bash: { "git *": "allow" },
            "ba*": { "git push *": "ask" },
          },
        },
      },
    },
  },
)

// ── Milestone 2 corrective 7 (F1-B overlapping wildcard permission names) ─
// The permission evaluator matches permission names with Wildcard.match, so
// `b?sh` and `ba*` both apply to `bash`. Replaying them independently under a
// parent wildcard deny dropped the later denial and let `git push origin`
// resolve to allow. The replay must keep overlapping wildcard names in order.

it.instance(
  "F1-B. overlapping wildcard permission names keep the later narrower deny and ask under a parent wildcard deny",
  () =>
    Effect.gen(function* () {
      const denyChild = yield* Agent.use.get("wildcard-overlap-deny-executor")
      expect(denyChild).toBeDefined()
      expect(Permission.evaluate("bash", "git status", denyChild!.permission).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", denyChild!.permission).action).toBe("deny")
      const denyParent = testAgent({
        name: "wildcard-deny-coordinator",
        mode: "primary",
        permission: { "*": "deny", task: { "wildcard-overlap-deny-executor": "allow" } },
      })
      const denyDerived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: denyParent,
        subagent: denyChild!,
      })
      const denyEffective = Permission.merge(denyChild!.permission, denyDerived)
      expect(Permission.evaluate("bash", "git status", denyEffective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", denyEffective).action).toBe("deny")
      expect(Permission.evaluate("bash", "ls", denyEffective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", denyEffective).action).toBe("deny")
      expect(Permission.evaluate("read", "README.md", denyEffective).action).toBe("deny")
      const denyGrant = effectiveToolAuthorization(denyChild!.permission, denyDerived, ["bash", "read", "glob"])
      expect(denyGrant).not.toContain("bash")
      expect(denyGrant).not.toContain("b?sh")
      expect(denyGrant).not.toContain("ba*")
      expect(denyGrant).not.toContain("*")

      const askChild = yield* Agent.use.get("wildcard-overlap-ask-executor")
      expect(askChild).toBeDefined()
      expect(Permission.evaluate("bash", "git status", askChild!.permission).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", askChild!.permission).action).toBe("ask")
      const askParent = testAgent({
        name: "wildcard-deny-coordinator",
        mode: "primary",
        permission: { "*": "deny", task: { "wildcard-overlap-ask-executor": "allow" } },
      })
      const askDerived = deriveSubagentSessionPermission({
        parentSessionPermission: [],
        parentAgent: askParent,
        subagent: askChild!,
      })
      const askEffective = Permission.merge(askChild!.permission, askDerived)
      expect(Permission.evaluate("bash", "git status", askEffective).action).toBe("allow")
      expect(Permission.evaluate("bash", "git push origin", askEffective).action).toBe("ask")
      expect(Permission.evaluate("bash", "ls", askEffective).action).toBe("deny")
      expect(Permission.evaluate("bash", "*", askEffective).action).toBe("deny")
    }),
  {
    config: {
      agent: {
        "wildcard-overlap-deny-executor": {
          description: "Executor with overlapping wildcard-name allow and deny",
          mode: "subagent",
          permission: {
            "b?sh": { "git *": "allow" },
            "ba*": { "git push *": "deny" },
          },
        },
        "wildcard-overlap-ask-executor": {
          description: "Executor with overlapping wildcard-name allow and ask",
          mode: "subagent",
          permission: {
            "b?sh": { "git *": "allow" },
            "ba*": { "git push *": "ask" },
          },
        },
      },
    },
  },
)
