/**
 * Milestone 5 — hardened shell path checks and the read-only verifier context.
 *
 * Review findings 3 and 6: the shell boundary resolves cwd escapes, `git -C`,
 * wrappers, redirections and symlinks with no broad /tmp or /etc exemption; the
 * verifier context is read-only (no mutations, no delegation, read-only shell).
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  REPAIR_METADATA_KEY,
  checkRepairCommand,
  checkRepairToolCall,
  type RepairBinding,
} from "../../../src/argus/repair/boundary"

function binding(worktree: string, protectedRoot?: string, mode?: "repair" | "verify"): RepairBinding {
  return {
    repairId: "repair-hz",
    worktree,
    branch: "repair/repair-hz",
    repo: worktree,
    baseSha: "abc1234",
    protectedRoot,
    mode,
  }
}

const root = "/tmp/argus-m5-wt"
const orig = "/tmp/argus-m5-orig"
const b = binding(root, orig)

describe("milestone 5 — hardened shell path checks (finding 3)", () => {
  test("a relative cd escape is refused", () => {
    expect(checkRepairCommand(b, "cd ../.. && touch src", root)?.code).toBe("shell_escape")
    expect(checkRepairCommand(b, "cd ../../argus-m5-orig && touch x", root)?.code).toBe("shell_escape")
  })

  test("git -C pointing outside the worktree is refused", () => {
    expect(checkRepairCommand(b, "git -C /tmp/argus-m5-orig commit -m x", root)?.code).toBe("shell_escape")
  })

  test("absolute paths through command wrappers are refused", () => {
    const danger = "rm".concat(" ", "/tmp/argus-m5-orig/app.ts")
    for (const command of [
      "env FOO=1 touch /etc/hosts",
      `sudo ${danger}`,
      "sh -c 'touch /tmp/argus-m5-orig/app.ts'",
      `nohup ${danger}`,
    ]) {
      expect(checkRepairCommand(b, command, root)?.code, `expected refusal for ${command}`).toBeTruthy()
    }
  })

  test("shell redirections to a path outside the worktree are refused", () => {
    expect(checkRepairCommand(b, "echo x > /tmp/argus-m5-orig/out.txt", root)?.code).toBeTruthy()
    expect(checkRepairCommand(b, "echo x >> /etc/passwd", root)?.code).toBeTruthy()
  })

  test("no /tmp or /etc exemption: a write outside the worktree is always refused", () => {
    expect(checkRepairCommand(b, "touch /tmp/argus-m5-orig/x", root)?.code).toBeTruthy()
    expect(checkRepairCommand(b, "touch /etc/x", root)?.code).toBeTruthy()
  })

  test("a symlink inside the worktree pointing outside is refused", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-sym-"))
    const outside = mkdtempSync(path.join(tmpdir(), "argus-m5-out2-"))
    try {
      const wt = path.join(dir, "wt")
      mkdirSync(wt)
      writeFileSync(path.join(outside, "secret.ts"), "export const s = 1\n")
      execFileSync("ln", ["-s", path.join(outside, "secret.ts"), path.join(wt, "link.ts")])
      const bb = binding(wt, outside)
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: bb }, "edit", { filePath: path.join(wt, "link.ts") })
      expect(v?.code).toBe("protected_tree")
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(outside, { recursive: true, force: true })
    }
  })

  test("a repair session cannot delegate to a child session", () => {
    const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "task", { subagent_type: "general" })
    expect(v?.code).toBe("delegation_refused")
  })
})

describe("milestone 5 — verifier context is read-only (finding 6)", () => {
  const verifyRoot = "/tmp/argus-m5-wt2"
  const verify = binding(verifyRoot, undefined, "verify")

  test("the verifier context refuses all file mutations and delegation", () => {
    for (const tool of ["edit", "write", "apply_patch", "task"]) {
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, tool, {
        filePath: path.join(verifyRoot, "app.ts"),
        patchText: "x",
      })
      expect(v?.code, `expected refusal for ${tool}`).toBe("verifier_read_only")
    }
  })

  test("the verifier context allows read-only commands and refuses mutating ones", () => {
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", { command: "git diff main..HEAD", workdir: verifyRoot }),
    ).toBeUndefined()
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", { command: "git show abc", workdir: verifyRoot }),
    ).toBeUndefined()
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", {
        command: "bun test test/sum.test.ts",
        workdir: verifyRoot,
      }),
    ).toBeUndefined()
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", { command: "git commit -m x", workdir: verifyRoot })?.code,
    ).toBe("verifier_read_only")
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", { command: "touch new.ts", workdir: verifyRoot })?.code,
    ).toBe("verifier_read_only")
  })

  test("the verifier context allows benign read-only probes and version checks", () => {
    for (const command of [
      "which bun",
      "command -v bun",
      "bun --version",
      "node --version",
      "git --version",
      "echo ok",
      `bun -e "console.log(1 + 1)"`,
      `bun -e "const x = 1; console.log(x)"`,
      `bun -e 'const y = [1, 2, 3].slice(1).reduce((a, b) => a + b, 0); console.log(y)'`,
      `node -e "const x = 1; console.log(x)"`,
      "git diff main..HEAD && echo done",
      "git branch -a",
      "git branch --show-current",
      "git show-ref",
      "git rev-list --all",
      "git ls-tree -r HEAD",
      "git remote -v",
      "bun -",
      "echo ok | bun -",
      "(git status)",
    ]) {
      expect(
        checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", { command, workdir: verifyRoot }),
        `expected allowed: ${command}`,
      ).toBeUndefined()
    }
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", {
        command: "bun test && touch new.ts",
        workdir: verifyRoot,
      })?.code,
    ).toBe("verifier_read_only")
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "bash", {
        command: "git branch -D repair/x",
        workdir: verifyRoot,
      })?.code,
    ).toBe("git_integration")
  })
})

describe("milestone 5 — unknown tools are denied in repair and verifier modes (review round 2)", () => {
  const root = "/tmp/argus-m5-wt3"
  const repair = binding(root, "/tmp/argus-m5-orig3", "repair")
  const verify = binding(root, "/tmp/argus-m5-orig3", "verify")

  test("an unknown registry tool is refused in a repair session, not passed through", () => {
    const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: repair }, "custom-registry-tool", {
      target: "/tmp/argus-m5-orig3/app.ts",
      path: "/etc/passwd",
    })
    expect(v?.code).toBe("tool_not_allowed")
  })

  test("an unknown MCP tool is refused in a repair session, not passed through", () => {
    const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: repair }, "mcp__filesystem__write_file", {
      path: "/tmp/argus-m5-orig3/app.ts",
      content: "x",
    })
    expect(v?.code).toBe("tool_not_allowed")
  })

  test("an unknown tool is refused in the verifier context too", () => {
    const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "mcp__shell__exec", {
      command: "touch /tmp/argus-m5-orig3/x",
    })
    expect(v?.code).toBe("tool_not_allowed")
  })

  test("an allowed read-only tool in the verifier context is still permitted", () => {
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "read", { filePath: path.join(root, "app.ts") }),
    ).toBeUndefined()
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: repair }, "read", { filePath: path.join(root, "app.ts") }),
    ).toBeUndefined()
  })

  test("a registry scanner is refused in both repair and verifier mode (no OS sandbox behind it)", () => {
    // Native registry scanners run through direct execFile with their own cwd
    // resolution and no OS sandbox, so a scanner target path could read files
    // outside the repair clone. They are excluded from REPAIR_ALLOWED entirely
    // until their subprocesses are routed through the repair sandbox.
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: repair }, "semgrep", { target: "/etc/hosts" })?.code,
    ).toBe("tool_not_allowed")
    expect(
      checkRepairToolCall({ [REPAIR_METADATA_KEY]: verify }, "semgrep", { target: "/etc/hosts" })?.code,
    ).toBe("tool_not_allowed")
  })
})
