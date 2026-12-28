/**
 * Milestone 5 — repair-session boundary (AC5.3, AC5.7).
 *
 * Enforcement at the tool boundary, proven by attempted operations: a session
 * bound to a repair worktree cannot mutate anything outside it or integrate the
 * repair, and an ordinary session is unaffected.
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  REPAIR_METADATA_KEY,
  checkRepairCommand,
  checkRepairPath,
  checkRepairToolCall,
  readRepairBinding,
  type RepairBinding,
} from "../../../src/argus/repair/boundary"
import { createRepairWorkspace } from "../../../src/argus/repair/workflow"

function binding(worktree: string, protectedRoot?: string): RepairBinding {
  return {
    repairId: "repair-1",
    worktree,
    branch: "repair/repair-1",
    repo: worktree,
    baseSha: "abc1234",
    protectedRoot,
  }
}

describe("milestone 5 — repair boundary paths", () => {
  test("a mutation inside the repair worktree is allowed", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    try {
      const b = binding(root)
      expect(checkRepairPath(b, path.join(root, "src", "a.ts"))).toBeUndefined()
      expect(checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "edit", { filePath: path.join(root, "src", "a.ts") })).toBeUndefined()
      expect(checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "write", { filePath: path.join(root, "x.ts") })).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test("a mutation outside the repair worktree is refused before it runs", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    const outside = mkdtempSync(path.join(tmpdir(), "argus-m5-outside-"))
    try {
      const b = binding(root)
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "edit", {
        filePath: path.join(outside, "victim.ts"),
      })
      expect(v?.code).toBe("path_outside_worktree")
      const w = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "write", {
        filePath: path.join(outside, "victim.ts"),
      })
      expect(w?.code).toBe("path_outside_worktree")
      const traversal = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "edit", {
        filePath: path.join(root, "..", "escape.ts"),
      })
      expect(traversal?.code).toBe("path_outside_worktree")
    } finally {
      rmSync(root, { recursive: true, force: true })
      rmSync(outside, { recursive: true, force: true })
    }
  })

  test("a mutation in the protected original investigation tree is refused", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    const original = mkdtempSync(path.join(tmpdir(), "argus-m5-original-"))
    try {
      const b = binding(root, original)
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "edit", {
        filePath: path.join(original, "src", "app.ts"),
      })
      expect(v?.code).toBe("protected_tree")
    } finally {
      rmSync(root, { recursive: true, force: true })
      rmSync(original, { recursive: true, force: true })
    }
  })

  test("integrating git operations are refused in a repair session", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    try {
      const b = binding(root)
      for (const command of [
        "git push origin repair/repair-1",
        "git merge master",
        "git rebase master",
        "git cherry-pick abc1234",
        "git tag v1.0.0",
        "git worktree add ../other",
        "git checkout master",
        "git switch main",
        "git update-ref refs/heads/main abc1234",
      ]) {
        const v = checkRepairCommand(b, command, root)
        expect(v?.code, `expected ${command} to be refused`).toBe("git_integration")
      }
      // Ordinary repair work is allowed.
      expect(checkRepairCommand(b, "git add src/a.ts", root)).toBeUndefined()
      expect(checkRepairCommand(b, "git commit -m fix", root)).toBeUndefined()
      expect(checkRepairCommand(b, "git status", root)).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test("a bash command referencing a path outside the worktree is refused", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    try {
      const b = binding(root)
      const v = checkRepairCommand(b, "touch /etc/passwd", root) ?? checkRepairCommand(b, "rm /Users/someone/other/file.ts", root)
      expect(v?.code).toBe("shell_escape")
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test("an ordinary session (no repair binding) is unaffected", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    try {
      expect(checkRepairToolCall({}, "bash", { command: "git push origin main" })).toBeUndefined()
      expect(checkRepairToolCall(undefined, "edit", { filePath: "/tmp/anything.ts" })).toBeUndefined()
      expect(readRepairBinding({})).toBeUndefined()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test("a malformed repair binding fails closed", () => {
    const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: { worktree: "", branch: "" } }, "bash", {
      command: "echo hi",
    })
    expect(v?.code).toBe("malformed_binding")
  })

  test("an apply_patch touching a file outside the worktree is refused", () => {
    const root = mkdtempSync(path.join(tmpdir(), "argus-m5-boundary-"))
    try {
      const b = binding(root)
      const patch = `*** Begin Patch\n*** Update File: ${path.join(tmpdir(), "outside-file.ts")}\n@@\n-a\n+b\n*** End Patch`
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "apply_patch", { patchText: patch })
      expect(v?.code).toBe("path_outside_worktree")
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — clone isolation is enforced against a real git repo", () => {
  test("a repair clone on its own branch cannot modify the original tree or refs via git", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-realgit-"))
    try {
      const repo = path.join(dir, "repo")
      mkdirSync(repo)
      const git = (args: string[], cwd = repo) =>
        execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
          cwd,
          encoding: "utf-8",
        })
      git(["init", "-q", "-b", "main"])
      writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
      git(["add", "-A"])
      git(["commit", "-q", "-m", "base"])
      const baseSha = git(["rev-parse", "HEAD"]).trim()

      const created = await createRepairWorkspace({
        repairId: "repair-1",
        repo,
        protectedRoot: repo,
        baseSha,
        root: path.join(dir, "worktrees"),
      })
      if ("error" in created) throw new Error(created.error)
      const worktree = created.workspace.worktree

      // The repair workspace is a separate clone on its own branch, and the
      // original repository has no repair branch or metadata shared with it.
      expect(git(["rev-parse", "--abbrev-ref", "HEAD"], worktree).trim()).toBe("repair/repair-1")
      expect(git(["rev-parse", "--abbrev-ref", "HEAD"], repo).trim()).toBe("main")
      expect(git(["branch", "--list", "repair/*"], repo).trim()).toBe("")
      expect(git(["rev-parse", "--absolute-git-dir"], worktree).trim()).not.toBe(
        git(["rev-parse", "--absolute-git-dir"], repo).trim(),
      )

      // A commit in the repair clone does not move the original branch.
      writeFileSync(path.join(worktree, "app.ts"), "export const a = 2\n")
      git(["add", "-A"], worktree)
      git(["commit", "-q", "-m", "repair"], worktree)
      expect(git(["rev-parse", "HEAD"], repo).trim()).toBe(baseSha)
      expect(git(["rev-parse", "HEAD"], worktree).trim()).not.toBe(baseSha)

      // The boundary refuses a mutation to the original tree from the repair session.
      const b = binding(worktree, repo)
      const v = checkRepairToolCall({ [REPAIR_METADATA_KEY]: b }, "edit", {
        filePath: path.join(repo, "app.ts"),
      })
      expect(v?.code).toBe("protected_tree")
      // ... and refuses to integrate the repair.
      expect(checkRepairCommand(b, "git push origin repair/repair-1", worktree)?.code).toBe("git_integration")
      // From the original repo the refusal is the protected tree; from inside the
      // clone the same command is refused as an integrating git operation.
      expect(checkRepairCommand(b, "git merge repair/repair-1", repo)?.code).toBe("protected_tree")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
