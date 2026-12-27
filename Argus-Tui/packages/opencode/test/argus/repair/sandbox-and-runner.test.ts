/**
 * Milestone 5 — OS shell confinement (finding 1), production runner
 * registration (finding 2), and mandatory verifier identity (finding 3).
 */
import { afterEach, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  repairSandboxProfile,
  shellSandboxAvailable,
} from "../../../src/argus/repair/boundary"
import { hasRepairRunner, setRepairRunner, resetRepairTrigger } from "../../../src/argus/repair/autonomous"
import { orchestrateRepair } from "../../../src/argus/repair/orchestrate"
import { installProductionRepairRunner } from "../../../src/argus/repair/production-runner"
import type { RepairFailureReport } from "../../../src/argus/repair/workflow"

afterEach(() => {
  resetRepairTrigger()
  setRepairRunner(undefined)
})

describe("milestone 5 — sandbox profile confines writes (finding 1)", () => {
  const supported = shellSandboxAvailable()

  test("the repair profile allows writes only inside the worktree (no broad temp hole)", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-prof-"))
    try {
      const wt = path.join(dir, "wt")
      mkdirSync(wt)
      const profile = repairSandboxProfile(wt, { repo: path.join(dir, "repo") })
      // The profile names the symlink-resolved (real) worktree path.
      const real = execFileSync("python3", ["-c", `import os;print(os.path.realpath(${JSON.stringify(wt)}))`], {
        encoding: "utf-8",
      }).trim()
      expect(profile).toContain(`(allow file-write* (subpath "${real}"))`)
      // No broad temp-root write allowance (only the worktree's real path and the
      // repo .git are allowed), and writes are denied by default.
      expect(profile).not.toContain('(subpath "/private/var/folders")')
      expect(profile).not.toContain('(subpath "/tmp")')
      expect(profile).toContain("(deny file-write*)")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("with a sandbox available, a write inside the worktree succeeds and every escape is refused", () => {
    if (!supported) {
      // No sandbox: the boundary refuses repair bash instead of running unconfined.
      expect(supported).toBe(false)
      return
    }
    const base = mkdtempSync(path.join(tmpdir(), "argus-m5-sbx-"))
    try {
      const wt = path.join(base, "wt")
      const out = path.join(base, "out")
      mkdirSync(wt)
      mkdirSync(out)
      writeFileSync(path.join(out, "secret.txt"), "s\n")
      const profile = repairSandboxProfile(wt, { repo: path.join(base, "repo") })
      const run = (command: string) => {
        try {
          execFileSync("sandbox-exec", ["-p", profile, "/bin/bash", "-c", command], {
            cwd: wt,
            encoding: "utf-8",
            stdio: "pipe",
          })
          return true
        } catch {
          return false
        }
      }
      // Inside the worktree: allowed.
      expect(run("echo hi > inside.txt && echo ok")).toBe(true)
      expect(existsSync(path.join(wt, "inside.txt"))).toBe(true)

      // Every escape attempt must leave the outside filesystem untouched. We
      // assert on the effect (no file written, secret unchanged), not on exit
      // code: `echo $(… > escape)` returns 0 from echo even when the write is denied.
      const escapes: Array<[string, string, string]> = [
        ["shell redirection", `echo x > ${path.join(out, "redir.txt")}`, "redir.txt"],
        ["python write", `python3 -c "open('${path.join(out, "py.txt")}','w').write('x')"`, "py.txt"],
        ["node write", `node -e "require('fs').writeFileSync('${path.join(out, "nd.txt")}','x')"`, "nd.txt"],
        ["command substitution", `echo $(echo z > ${path.join(out, "sub.txt")})`, "sub.txt"],
        ["wrapper", `env FOO=1 sh -c "echo w > ${path.join(out, "wr.txt")}"`, "wr.txt"],
      ]
      for (const [name, command, file] of escapes) {
        run(command)
        expect(existsSync(path.join(out, file)), `${name} must not write ${file}`).toBe(false)
      }
      // A symlink inside the worktree pointing outside cannot be written through.
      run(`ln -s ${path.join(out, "secret.txt")} link.txt; echo y > link.txt`)
      expect(readFileSync(path.join(out, "secret.txt"), "utf-8")).toBe("s\n")
      // The outside directory is untouched: no new files and the secret is intact.
      expect(readFileSync(path.join(out, "secret.txt"), "utf-8")).toBe("s\n")
      for (const f of ["redir.txt", "py.txt", "nd.txt", "sub.txt", "wr.txt"]) {
        expect(existsSync(path.join(out, f)), `${f} must not exist`).toBe(false)
      }
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — production runner registration (finding 2)", () => {
  test("installProductionRepairRunner registers a real runner (not a mock) and can be observed", () => {
    expect(hasRepairRunner()).toBe(false)
    installProductionRepairRunner()
    expect(hasRepairRunner()).toBe(true)
    setRepairRunner(undefined)
    expect(hasRepairRunner()).toBe(false)
  })
})

describe("milestone 5 — mandatory verifier identity (finding 3)", () => {
  function gitRepo(): { dir: string; repo: string; baseSha: string } {
    const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-vid-"))
    const repo = path.join(dir, "repo")
    mkdirSync(repo)
    const git = (args: string[]) =>
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
        cwd: repo,
        encoding: "utf-8",
      })
    git(["init", "-q", "-b", "main"])
    writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
    git(["add", "-A"])
    git(["commit", "-q", "-m", "base"])
    return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
  }

  const defect: RepairFailureReport = {
    failureId: "repair-vid-1",
    component: "argus.planner.executor",
    operation: "clamp",
    errorType: "TypeError",
    message: "cannot read properties of undefined (reading 'offset')",
  }

  const handoverFor = (workspace: any, commit: string) => ({
    rootCause: "offset ignored",
    changedFiles: ["app.ts"],
    fixExplanation: "fix",
    regressionTests: [],
    commandsRun: [],
    worktree: workspace.worktree,
    branch: workspace.branch,
    baseSha: workspace.baseSha,
    repairCommit: commit,
  })

  test("a missing checkedCommit fails verification (never treated as verified)", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const res = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            return handoverFor(workspace, baseSha) as any
          },
          async runVerifier({ candidateCommit }) {
            // Verifier omits checkedCommit (identity missing).
            return { verdict: "VERIFIED", candidateCommit, reasons: ["ok"] } as any
          },
        },
      })
      expect(res.decision).toBe("abandon")
      expect(res.integration).toBeUndefined()
      expect(res.error ?? "").toContain("checkedCommit missing")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a mismatched checkedCommit fails verification", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const res = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            return handoverFor(workspace, baseSha) as any
          },
          async runVerifier({ candidateCommit }) {
            return {
              verdict: "VERIFIED",
              candidateCommit,
              checkedCommit: "0000000000000000000000000000000000000000",
              reasons: ["ok"],
            }
          },
        },
      })
      expect(res.decision).toBe("abandon")
      expect(res.integration).toBeUndefined()
      expect(res.error ?? "").toContain("verifier checked")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a correct checkedCommit passes and the verifier gets a detached checkout of the candidate", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      let sawCheckout = ""
      let checkoutHeadAtVerify = ""
      const res = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            // Simulate a real commit on the repair branch.
            writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
            const git = (args: string[]) =>
              execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
                cwd: workspace.worktree,
                encoding: "utf-8",
              })
            git(["add", "-A"])
            git(["commit", "-q", "-m", "fix"])
            const commit = git(["rev-parse", "HEAD"]).trim()
            return handoverFor(workspace, commit) as any
          },
          async runVerifier({ candidateCommit, checkout }) {
            sawCheckout = checkout
            checkoutHeadAtVerify = execFileSync("git", ["rev-parse", "HEAD"], {
              cwd: checkout,
              encoding: "utf-8",
            }).trim()
            return { verdict: "VERIFIED", candidateCommit, checkedCommit: checkoutHeadAtVerify, reasons: ["ok"] }
          },
        },
      })
      expect(res.decision).toBe("await_user_approval")
      expect(res.integration?.autoMerged).toBe(false)
      // The verifier read a detached checkout whose HEAD is exactly the candidate.
      expect(sawCheckout).not.toBe("")
      expect(checkoutHeadAtVerify).toBe(String(res.handover?.repairCommit ?? ""))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
