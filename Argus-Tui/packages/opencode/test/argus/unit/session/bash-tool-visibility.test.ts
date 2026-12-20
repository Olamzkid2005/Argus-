/**
 * The Bash tool must survive the real LLM-request permission filter.
 *
 * `ToolRegistry.ids()` returns built-ins before the agent's permission ruleset
 * is applied, so asserting on it proves nothing about what the model can call.
 * These tests exercise `resolveTools()` — the same function the request path
 * uses — against the real Argus security agents, so an allow/deny regression
 * cannot hide behind a registry-level assertion.
 */

import type { Tool } from "ai"
import { afterEach, expect } from "bun:test"
import { Effect, Layer } from "effect"
import { Agent } from "../../../../src/agent/agent"
import { Auth } from "../../../../src/auth"
import { Config } from "../../../../src/config/config"
import { RuntimeFlags } from "../../../../src/effect/runtime-flags"
import { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Plugin } from "../../../../src/plugin"
import { Provider } from "../../../../src/provider/provider"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Skill } from "../../../../src/skill"
import { resolveTools } from "../../../../src/session/llm/request"
import { disposeAllInstances } from "../../../fixture/fixture"
import { testEffect } from "../../../lib/effect"

const agentLayer = Agent.layer.pipe(
  Layer.provide(Plugin.defaultLayer),
  Layer.provide(Provider.defaultLayer),
  Layer.provide(Auth.defaultLayer),
  Layer.provide(Config.defaultLayer),
  Layer.provide(Skill.defaultLayer),
  Layer.provide(RuntimeFlags.defaultLayer),
)

const it = testEffect(agentLayer)

const tools: Record<string, Tool> = {
  bash: {} as Tool,
  read: {} as Tool,
  edit: {} as Tool,
}

const user: SessionV1.User = {
  id: "msg_test" as SessionV1.User["id"],
  sessionID: "ses_test" as SessionV1.User["sessionID"],
  time: { created: Date.now() },
  role: "user",
  agent: "build",
  model: { providerID: "anthropic" as never, modelID: "claude" as never },
}

const visible = Effect.fn("BashVisibilityTest.visible")(function* (
  agentName: string,
  overrides: PermissionV1.Ruleset = [],
) {
  const svc = yield* Agent.Service
  const agent = yield* svc.get(agentName)
  expect(agent).toBeDefined()
  return Object.keys(resolveTools({ tools, agent: agent!, permission: overrides, user })).sort()
})

afterEach(async () => {
  await disposeAllInstances()
})

it.instance("bash is visible to roles allowed to run it", () =>
  Effect.gen(function* () {
    for (const name of ["build", "vuln-scan", "attacker", "verifier"]) {
      expect(yield* visible(name), name).toContain("bash")
    }
  }),
)

it.instance("bash is filtered out for roles denied it", () =>
  Effect.gen(function* () {
    for (const name of ["recon", "reporter"]) {
      expect(yield* visible(name), name).not.toContain("bash")
      // The filter is per-tool: an unrelated allowed tool still survives.
      expect(yield* visible(name), name).toContain("read")
    }
  }),
)

it.instance("a session-level bash denial overrides a role allow", () =>
  Effect.gen(function* () {
    const denied = yield* visible("vuln-scan", [{ permission: "bash", pattern: "*", action: "deny" }])
    expect(denied).not.toContain("bash")
  }),
)

it.instance("a per-message user tool toggle filters bash last", () =>
  Effect.gen(function* () {
    const svc = yield* Agent.Service
    const agent = (yield* svc.get("vuln-scan"))!
    const filtered = resolveTools({
      tools,
      agent,
      permission: [],
      user: { ...user, tools: { bash: false } },
    })
    expect(Object.keys(filtered)).not.toContain("bash")
  }),
)
