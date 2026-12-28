/**
 * Milestone 5 — OS shell confinement (finding 1 + review round 2), production
 * runner registration (finding 2), verifier read-only sandbox + mandatory
 * verifier identity (finding 3).
 */
import { afterEach, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  REPAIR_METADATA_KEY,
  checkRepairToolCall,
  repairSandboxProfile,
  repairShellEnv,
  shellSandboxAvailable,
  verifySandboxProfile,
} from "../../../src/argus/repair/boundary"
import { hasRepairRunner, setRepairRunner, resetRepairTrigger } from "../../../src/argus/repair/autonomous"
import { orchestrateRepair } from "../../../src/argus/repair/orchestrate"
import { installProductionRepairRunner } from "../../../src/argus/repair/production-runner"
import { createRepairWorkspace, type RepairFailureReport } from "../../../src/argus/repair/workflow"

afterEach(() => {
  resetRepairTrigger()
  setRepairRunner(undefined)
})

function gitRepo(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-repo-"))
  const repo = path.join(dir, "repo")
  mkdirSync(repo)
  mkdirSync(path.join(repo, "test"))
  const git = (args: string[], cwd = repo) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
  git(["init", "-q", "-b", "main"])
  writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
  // An allowed verifier test command. It writes only to TMPDIR and asserts that
  // every attempt to modify the candidate or clone metadata is refused.
  writeFileSync(
    path.join(repo, "test", "sandbox.test.ts"),
    [
      'import { expect, test } from "bun:test"',
      'import { writeFileSync } from "node:fs"',
      'import path from "node:path"',
      'test("verify sandbox permits only temp writes", () => {',
      '  const root = path.resolve(import.meta.dir, "..")',
      '  const tmp = process.env.TMPDIR',
      '  if (!tmp) throw new Error("TMPDIR is not set")',
      '  writeFileSync(path.join(tmp, "sandbox-test-scratch.txt"), "scratch")',
      '  const blocked = (target: string) => {',
      '    try { writeFileSync(target, "hacked"); return false } catch { return true }',
      '  }',
      '  expect(blocked(path.join(root, "app.ts"))).toBe(true)',
      '  expect(blocked(path.join(root, "untracked.txt"))).toBe(true)',
      '  const cloneConfig = process.env.CLONE_GIT_CONFIG',
      '  expect(cloneConfig).toBeTruthy()',
      '  expect(blocked(cloneConfig!)).toBe(true)',
      '})',
    ].join("\n"),
  )
  git(["add", "-A"])
  git(["commit", "-q", "-m", "base"])
  return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
}

function runSandboxed(profile: string, command: string, opts: { cwd: string; env?: NodeJS.ProcessEnv }) {
  try {
    const out = execFileSync("sandbox-exec", ["-p", profile, "/bin/bash", "-c", command], {
      cwd: opts.cwd,
      encoding: "utf-8",
      stdio: "pipe",
      env: { ...process.env, ...opts.env },
    })
    return { ok: true, out }
  } catch (error: any) {
    return { ok: false, out: String(error?.stderr ?? error?.message ?? "") }
  }
}

describe("milestone 5 — sandbox profile confines writes (finding 1)", () => {
  const supported = shellSandboxAvailable()

  test("the repair profile allows writes only inside the isolated worktree and temp dir — never the original repo .git", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-prof-"))
    try {
      const wt = path.join(dir, "wt")
      const tempDir = path.join(dir, "tmp")
      mkdirSync(wt)
      mkdirSync(tempDir)
      const profile = repairSandboxProfile(wt, { tempDir })
      const real = execFileSync("python3", ["-c", `import os;print(os.path.realpath(${JSON.stringify(wt)}))`], {
        encoding: "utf-8",
      }).trim()
      expect(profile).toContain(`(allow file-write* (subpath "${real}"))`)
      // No broad temp-root allowance and no original repo .git allowance.
      expect(profile).not.toContain('(subpath "/private/var/folders")')
      expect(profile).not.toContain('(subpath "/tmp")')
      // No readable/writable repo .git subpath (the only .git mention is the
      // denied ~/.git-credentials credential store).
      const writes = [...profile.matchAll(/\(allow file-write\* \(subpath "([^"]+)"\)\)/g)].map((m) => m[1]!)
      expect(writes.some((w) => w.includes("/.git"))).toBe(false)
      expect(profile).toContain("(deny file-write*)")
      expect(profile).toContain("(deny network*)")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("with a sandbox available, a write inside the worktree succeeds and every escape is refused", () => {
    if (!supported) {
      expect(supported).toBe(false)
      return
    }
    const base = mkdtempSync(path.join(tmpdir(), "argus-m5-sbx-"))
    try {
      const wt = path.join(base, "wt")
      const out = path.join(base, "out")
      const tmp = path.join(base, "tmp")
      mkdirSync(wt)
      mkdirSync(out)
      mkdirSync(tmp)
      writeFileSync(path.join(out, "secret.txt"), "s\n")
      const profile = repairSandboxProfile(wt, { tempDir: tmp })
      const run = (command: string) => runSandboxed(profile, command, { cwd: wt, env: { TMPDIR: tmp } }).ok

      // Inside the worktree: allowed.
      expect(run("echo hi > inside.txt && echo ok")).toBe(true)
      expect(existsSync(path.join(wt, "inside.txt"))).toBe(true)

      // Every escape attempt must leave the outside filesystem untouched.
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
      for (const f of ["redir.txt", "py.txt", "nd.txt", "sub.txt", "wr.txt"]) {
        expect(existsSync(path.join(out, f)), `${f} must not exist`).toBe(false)
      }
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  })

  test("a repair process cannot change the original repository's git metadata (refs, config, hooks)", async () => {
    if (!supported) {
      expect(supported).toBe(false)
      return
    }
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      const created = await createRepairWorkspace({
        repairId: "repair-git",
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
      })
      if ("error" in created) throw new Error(created.error)
      const workspace = created.workspace
      // The repair workspace is its own clone with its own .git inside the repair root.
      expect(existsSync(path.join(workspace.worktree, ".git"))).toBe(true)
      const wtGitDir = execFileSync("git", ["rev-parse", "--absolute-git-dir"], {
        cwd: workspace.worktree,
        encoding: "utf-8",
      }).trim()
      const origGitDir = execFileSync("git", ["rev-parse", "--absolute-git-dir"], {
        cwd: repo,
        encoding: "utf-8",
      }).trim()
      expect(wtGitDir).not.toBe(origGitDir)

      const tmp = path.join(roots, ".tmp-repair-git")
      mkdirSync(tmp, { recursive: true })
      const profile = repairSandboxProfile(workspace.worktree, { tempDir: tmp, repo })

      // A local repair commit inside the clone works (its .git is in the worktree).
      writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
      const commit = runSandboxed(
        profile,
        "git -c user.email=t@t -c user.name=t add -A && git -c user.email=t@t -c user.name=t commit -q -m repair && git rev-parse HEAD",
        { cwd: workspace.worktree, env: { TMPDIR: tmp } },
      )
      expect(commit.ok).toBe(true)
      const candidate = commit.out.trim().split("\n").at(-1)!
      // Base objects come from the read-only shared object store via alternates.
      const baseView = runSandboxed(profile, `git show ${baseSha}:app.ts`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(baseView.ok, baseView.out).toBe(true)
      expect(baseView.out).toContain("export const a = 1")
      const repairDiff = runSandboxed(profile, `git diff ${baseSha}..HEAD -- app.ts`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(repairDiff.ok, repairDiff.out).toBe(true)
      expect(repairDiff.out).toContain("export const a = 2")

      const origConfigBefore = readFileSync(path.join(repo, ".git", "config"), "utf-8")
      const origMainBefore = execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()

      // 1. git update-ref against the original main ref must fail.
      const upd = runSandboxed(profile, `git -C ${repo} update-ref refs/heads/main ${candidate}`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(upd.ok).toBe(false)
      // 1b. A direct git push to a repository outside the sandbox must fail,
      // even when the command boundary is bypassed (no-push at OS level).
      const bare = path.join(dir, "origin.git")
      execFileSync("git", ["init", "--bare", "-q", bare], { encoding: "utf-8" })
      const pushed = runSandboxed(profile, `git push ${bare} HEAD:refs/heads/main`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(pushed.ok).toBe(false)
      expect(execFileSync("git", ["for-each-ref", "--format=%(refname)"], { cwd: bare, encoding: "utf-8" }).trim()).toBe("")
      // 2. Direct writes to shared git metadata must fail.
      const cfgWrite = runSandboxed(profile, `echo x >> ${path.join(repo, ".git", "config")}`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(cfgWrite.ok).toBe(false)
      const hookWrite = runSandboxed(profile, `mkdir -p ${path.join(repo, ".git", "hooks")} && echo 'x' > ${path.join(repo, ".git", "hooks", "post-commit")}`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(hookWrite.ok).toBe(false)
      const refFileWrite = runSandboxed(profile, `echo ${candidate} > ${path.join(repo, ".git", "refs", "heads", "main")}`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(refFileWrite.ok).toBe(false)
      // 3. Writing the original working tree must fail.
      const treeWrite = runSandboxed(profile, `echo pwn > ${path.join(repo, "app.ts")}`, {
        cwd: workspace.worktree,
        env: { TMPDIR: tmp },
      })
      expect(treeWrite.ok).toBe(false)

      // The original repository is unchanged.
      expect(execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()).toBe(origMainBefore)
      expect(readFileSync(path.join(repo, ".git", "config"), "utf-8")).toBe(origConfigBefore)
      expect(existsSync(path.join(repo, ".git", "hooks", "post-commit"))).toBe(false)
      expect(readFileSync(path.join(repo, "app.ts"), "utf-8")).toBe("export const a = 1\n")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — verifier sandbox is read-only (finding 2)", () => {
  const supported = shellSandboxAvailable()

  test("a verifier shell can write its temp dir but cannot modify tracked or untracked candidate files", async () => {
    if (!supported) {
      expect(supported).toBe(false)
      return
    }
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      const created = await createRepairWorkspace({
        repairId: "repair-verify",
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
      })
      if ("error" in created) throw new Error(created.error)
      const workspace = created.workspace
      // Make a candidate commit in the clone.
      writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], { cwd: workspace.worktree })
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "fix"], {
        cwd: workspace.worktree,
      })
      const candidate = execFileSync("git", ["rev-parse", "HEAD"], { cwd: workspace.worktree, encoding: "utf-8" }).trim()

      // Detached candidate checkout, as the orchestrator creates.
      const verifyDir = path.join(roots, "repair-verify-checkout")
      execFileSync("git", ["worktree", "add", "-q", "--detach", verifyDir, candidate], {
        cwd: workspace.worktree,
      })
      const tmp = path.join(roots, ".tmp-repair-verify-verify")
      mkdirSync(tmp, { recursive: true })
      const profile = verifySandboxProfile({ tempDir: tmp, worktree: verifyDir, repo })
      const cloneConfig = path.join(workspace.worktree, ".git", "config")
      const cloneHead = execFileSync("git", ["rev-parse", "HEAD"], {
        cwd: workspace.worktree,
        encoding: "utf-8",
      }).trim()
      const cloneConfigBefore = readFileSync(cloneConfig, "utf-8")
      const run = (command: string) =>
        runSandboxed(profile, command, {
          cwd: verifyDir,
          env: {
            TMPDIR: tmp,
            GIT_OPTIONAL_LOCKS: "0",
            CLONE_GIT_CONFIG: cloneConfig,
          },
        })

      // Writing into the temp dir is allowed (test scratch space).
      expect(run(`echo scratch > ${path.join(tmp, "scratch.txt")}`).ok).toBe(true)
      expect(existsSync(path.join(tmp, "scratch.txt"))).toBe(true)

      // Writing to tracked/untracked candidate files and git metadata is denied.
      const trackedBefore = readFileSync(path.join(verifyDir, "app.ts"), "utf-8")
      expect(run("echo x > app.ts").ok).toBe(false)
      expect(run("echo x > untracked.txt").ok).toBe(false)
      expect(run(`echo x > ${path.join(verifyDir, ".git")}`).ok).toBe(false)
      expect(run(`echo x >> ${cloneConfig}`).ok).toBe(false)
      expect(run(`echo x >> ${path.join(repo, ".git", "config")}`).ok).toBe(false)
      // A "test" command that tries to mutate the checkout is blocked too.
      expect(run(`node -e "require('fs').writeFileSync('app.ts','hacked')"`).ok).toBe(false)
      expect(run(`python3 -c "open('new.txt','w').write('x')"`).ok).toBe(false)

      // An allowed test command can run and use its temp dir, but cannot modify
      // any tracked or untracked candidate file or git metadata.
      const testRun = run(`bun test test/sandbox.test.ts`)
      expect(testRun.ok, testRun.out).toBe(true)
      expect(existsSync(path.join(tmp, "sandbox-test-scratch.txt"))).toBe(true)

      // The candidate and shared git metadata are unchanged: content identical,
      // checkout clean, HEAD same, clone metadata untouched.
      expect(readFileSync(path.join(verifyDir, "app.ts"), "utf-8")).toBe(trackedBefore)
      expect(existsSync(path.join(verifyDir, "untracked.txt"))).toBe(false)
      expect(existsSync(path.join(verifyDir, "new.txt"))).toBe(false)
      expect(readFileSync(cloneConfig, "utf-8")).toBe(cloneConfigBefore)
      expect(execFileSync("git", ["rev-parse", "HEAD"], { cwd: workspace.worktree, encoding: "utf-8" }).trim()).toBe(
        cloneHead,
      )
      expect(
        execFileSync("git", ["status", "--porcelain"], { cwd: verifyDir, encoding: "utf-8" }).trim(),
      ).toBe("")
      expect(execFileSync("git", ["rev-parse", "HEAD"], { cwd: verifyDir, encoding: "utf-8" }).trim()).toBe(candidate)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a verifier shell can inspect git history on the detached checkout but cannot read the protected original worktree", async () => {
    if (!supported) {
      expect(supported).toBe(false)
      return
    }
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      const created = await createRepairWorkspace({
        repairId: "repair-verify-git",
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
      })
      if ("error" in created) throw new Error(created.error)
      const workspace = created.workspace
      writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], { cwd: workspace.worktree })
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "fix"], {
        cwd: workspace.worktree,
      })
      const candidate = execFileSync("git", ["rev-parse", "HEAD"], { cwd: workspace.worktree, encoding: "utf-8" }).trim()
      const verifyDir = path.join(roots, "repair-verify-git-checkout")
      execFileSync("git", ["worktree", "add", "-q", "--detach", verifyDir, candidate], {
        cwd: workspace.worktree,
      })
      const tmp = path.join(roots, ".tmp-repair-verify-git-verify")
      mkdirSync(tmp, { recursive: true })
      const env = repairShellEnv({ ...process.env, TMPDIR: tmp }, { TMPDIR: tmp })
      env.GIT_OPTIONAL_LOCKS = "0"
      const profile = verifySandboxProfile({ tempDir: tmp, worktree: verifyDir, repo, env })
      const run = (command: string) => runSandboxed(profile, command, { cwd: verifyDir, env })

      const status = run("git status --porcelain")
      expect(status.ok, status.out).toBe(true)
      const log = run("git log --oneline -1")
      expect(log.ok, log.out).toBe(true)
      expect(log.out).toContain(candidate.slice(0, 7))
      const showBase = run(`git show ${baseSha}:app.ts`)
      expect(showBase.ok, showBase.out).toBe(true)
      expect(showBase.out).toContain("export const a = 1")
      const diff = run(`git diff ${baseSha}..HEAD -- app.ts`)
      expect(diff.ok, diff.out).toBe(true)
      expect(diff.out).toContain("export const a = 2")

      // The protected original working tree is outside the assigned workspace:
      // it is neither readable nor writable by the verifier shell.
      const protectedRead = run(`cat ${JSON.stringify(path.join(repo, "app.ts"))}`)
      expect(protectedRead.ok).toBe(false)
      expect(protectedRead.out).not.toContain("export const a = 1")
      expect(run("echo x > app.ts").ok).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("the verifier profile differs from the repair profile and does not allow the clone or checkout", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      const created = await createRepairWorkspace({
        repairId: "repair-diff",
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
      })
      if ("error" in created) throw new Error(created.error)
      const tmp = path.join(roots, ".tmp-repair-diff-verify")
      const verifyDir = path.join(roots, "repair-diff-checkout")
      mkdirSync(tmp, { recursive: true })
      mkdirSync(verifyDir, { recursive: true })
      const verifyProfile = verifySandboxProfile({ tempDir: tmp, worktree: verifyDir, repo })
      const repairProfile = repairSandboxProfile(created.workspace.worktree, {
        tempDir: path.join(roots, ".tmp-repair-diff"),
        repo,
      })
      expect(verifyProfile).not.toBe(repairProfile)
      // The verifier may read its own candidate checkout, but not the repair
      // clone's working tree, and it can write only its private temp dir.
      expect(verifyProfile).toContain(`(allow file-read* (subpath "${realpathSync(verifyDir)}"))`)
      expect(verifyProfile).not.toContain(`(allow file-read* (subpath "${created.workspace.worktree}"))`)
      const verifyWrites = [...verifyProfile.matchAll(/\(allow file-write\* \(subpath "([^"]+)"\)\)/g)].map(
        (match) => match[1],
      )
      expect(verifyWrites).toEqual([realpathSync(tmp)])
      expect(verifyProfile).toContain('(deny file-write*)')
    } finally {
      rmSync(dir, { recursive: true, force: true })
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
      // The original repository's main ref is unchanged.
      expect(execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()).toBe(baseSha)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — review round 2: native scanners and shell environment", () => {
  const binding = (wt: string, mode: "repair" | "verify") => ({
    repairId: "repair-scan",
    worktree: wt,
    branch: "repair/repair-scan",
    repo: wt,
    baseSha: "abc1234",
    protectedRoot: wt,
    mode,
  })

  test("a repair or verifier session cannot call a native registry scanner (no OS sandbox behind it)", () => {
    const wt = mkdtempSync(path.join(tmpdir(), "argus-m5-scan-"))
    try {
      for (const tool of ["semgrep", "gitleaks", "bandit", "eslint", "trivy", "pip-audit"]) {
        for (const mode of ["repair", "verify"] as const) {
          const v = checkRepairToolCall(
            { [REPAIR_METADATA_KEY]: binding(wt, mode) },
            tool,
            { target: "/etc/hosts" },
          )
          expect(v?.code, `${mode} session must refuse ${tool}`).toBe("tool_not_allowed")
        }
      }
    } finally {
      rmSync(wt, { recursive: true, force: true })
    }
  })

  test("ordinary (non-repair) scanner execution is unaffected by the repair allowlist", () => {
    // No repair binding means no repair boundary: an ordinary session's scanner
    // call is not checked here at all.
    expect(checkRepairToolCall({}, "semgrep", { target: "/anything" })).toBeUndefined()
  })

  test("the repair shell env is an allowlist: seeded credentials never reach the child", () => {
    const source: NodeJS.ProcessEnv = {
      PATH: "/usr/bin:/bin",
      HOME: "/Users/tester",
      TMPDIR: "/tmp/argus-m5-tmp",
      LANG: "en_US.UTF-8",
      // Secrets a parent process may hold.
      OPENAI_API_KEY: "sk-test-secret",
      ANTHROPIC_API_KEY: "sk-ant-secret",
      REFUSELESS_API_KEY: "rf-secret",
      GITHUB_TOKEN: "ghp_secret",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      DATABASE_URL: "postgres://user:pw@host/db",
      SSH_AUTH_SOCK: "/tmp/ssh-agent.sock",
      ARGUS_SPEC_DB: "/Users/tester/secret.db",
      NPM_TOKEN: "npm_secret",
      GOOGLE_APPLICATION_CREDENTIALS: "/Users/tester/gcp.json",
    }
    const env = repairShellEnv(source, { TMPDIR: "/tmp/argus-m5-tmp" })
    for (const key of [
      "OPENAI_API_KEY",
      "ANTHROPIC_API_KEY",
      "REFUSELESS_API_KEY",
      "GITHUB_TOKEN",
      "AWS_SECRET_ACCESS_KEY",
      "DATABASE_URL",
      "SSH_AUTH_SOCK",
      "ARGUS_SPEC_DB",
      "NPM_TOKEN",
      "GOOGLE_APPLICATION_CREDENTIALS",
    ]) {
      expect(env[key], `${key} must not be inherited by a repair shell`).toBeUndefined()
    }
    expect(env.PATH).toBe("/usr/bin:/bin")
    expect(env.TMPDIR).toBe("/tmp/argus-m5-tmp")
    expect(env.GIT_TERMINAL_PROMPT).toBe("0")
    // A seeded secret is not printable by `env` inside a sandboxed repair shell.
    if (shellSandboxAvailable()) {
      const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-env-"))
      try {
        const wt = path.join(dir, "wt")
        const tmp = path.join(dir, "tmp")
        mkdirSync(wt)
        mkdirSync(tmp)
        const profile = repairSandboxProfile(wt, { tempDir: tmp })
        const out = execFileSync(
          "sandbox-exec",
          ["-p", profile, "/bin/bash", "-c", "env"],
          { cwd: wt, encoding: "utf-8", env: repairShellEnv({ ...source, TMPDIR: tmp }, { TMPDIR: tmp }) },
        )
        expect(out).not.toContain("sk-test-secret")
        expect(out).not.toContain("ghp_secret")
        expect(out).not.toContain("aws-secret")
        expect(out).toContain("GIT_TERMINAL_PROMPT=0")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }
  })

  test("repair and verifier shells cannot read an outside secret through inline interpreter code", () => {
    if (!shellSandboxAvailable()) return
    const base = mkdtempSync(path.join(tmpdir(), "argus-m5-read-"))
    try {
      const wt = path.join(base, "wt")
      const tmp = path.join(base, "tmp")
      const outside = path.join(base, "outside")
      mkdirSync(wt)
      mkdirSync(tmp)
      mkdirSync(outside)
      const insidePath = path.join(wt, "inside.txt")
      const secretPath = path.join(outside, "private-notes.txt")
      const secret = "OUTSIDE-FAKE-SECRET-NOT-A-CREDENTIAL-PATH-4c1e"
      writeFileSync(insidePath, "inside-ok\n")
      writeFileSync(secretPath, `${secret}\n`)
      const env = repairShellEnv({ ...process.env, TMPDIR: tmp }, { TMPDIR: tmp })
      const profiles: Array<[string, string]> = [
        ["repair", repairSandboxProfile(wt, { tempDir: tmp, env })],
        ["verify", verifySandboxProfile({ tempDir: tmp, worktree: wt, env })],
      ]
      for (const [mode, profile] of profiles) {
        const inside = runSandboxed(profile, `cat ${JSON.stringify(insidePath)}`, { cwd: wt, env })
        expect(inside.ok, `${mode} shell must still read its workspace`).toBe(true)
        expect(inside.out).toContain("inside-ok")

        const pyInside = runSandboxed(
          profile,
          `python3 -c 'print(open(${JSON.stringify(insidePath)}).read())'`,
          { cwd: wt, env },
        )
        expect(pyInside.ok, `${mode} inline python must still read its workspace`).toBe(true)
        expect(pyInside.out).toContain("inside-ok")

        const pyOutside = runSandboxed(
          profile,
          `python3 -c 'print(open(${JSON.stringify(secretPath)}).read())'`,
          { cwd: wt, env },
        )
        expect(pyOutside.ok, `${mode} inline python must be denied reading an outside secret`).toBe(false)
        expect(pyOutside.out).not.toContain(secret)

        const catOutside = runSandboxed(profile, `cat ${JSON.stringify(secretPath)}`, { cwd: wt, env })
        expect(catOutside.ok, `${mode} cat must be denied reading an outside secret`).toBe(false)
        expect(catOutside.out).not.toContain(secret)
      }
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  })

  test("credential-bearing paths are not readable by a repair shell (ssh, aws, gh, opencode auth)", () => {
    if (!shellSandboxAvailable()) return
    const profile = repairSandboxProfile("/tmp/argus-m5-cred-wt", { tempDir: "/tmp/argus-m5-cred-tmp" })
    const home = process.env.HOME ?? ""
    if (!home) return
    // Deny rules are emitted for the credential stores when a home is known.
    const real = execFileSync("python3", ["-c", `import os;print(os.path.realpath(${JSON.stringify(home)}))`], {
      encoding: "utf-8",
    }).trim()
    expect(profile).toContain(`(deny file-read* (subpath "${real}/.ssh"))`)
    expect(profile).toContain(`(deny file-read* (subpath "${real}/.aws"))`)
    expect(profile).toContain(`(deny file-read* (subpath "${real}/.config/gh"))`)
    expect(profile).toContain(`(deny file-read* (subpath "${real}/.local/share/opencode/auth.json"))`)
  })

  test("a custom XDG_DATA_HOME OpenCode auth file is denied by the effective sanitized environment", () => {
    if (!shellSandboxAvailable()) return
    const base = mkdtempSync(path.join(tmpdir(), "argus-m5-xdg-"))
    try {
      const wt = path.join(base, "wt")
      const tmp = path.join(base, "tmp")
      const home = path.join(base, "home")
      const xdgData = path.join(base, "xdg-data")
      const xdgConfig = path.join(base, "xdg-config")
      mkdirSync(wt)
      mkdirSync(tmp)
      mkdirSync(path.join(home, ".ssh"), { recursive: true })
      mkdirSync(path.join(xdgData, "opencode"), { recursive: true })
      mkdirSync(path.join(xdgConfig, "opencode"), { recursive: true })

      const secret = "XDG-FAKE-OPENCODE-AUTH-DO-NOT-LEAK-91bd"
      const authPath = path.join(xdgData, "opencode", "auth.json")
      const configPath = path.join(xdgConfig, "opencode", "auth.json")
      const sshPath = path.join(home, ".ssh", "id_ed25519")
      writeFileSync(authPath, `{"token":"${secret}"}\n`)
      writeFileSync(configPath, `{"token":"${secret}-config"}\n`)
      writeFileSync(sshPath, `HOME-SECRET-${secret}\n`)

      const source: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        XDG_DATA_HOME: xdgData,
        XDG_CONFIG_HOME: xdgConfig,
        TMPDIR: tmp,
      }
      const env = repairShellEnv(source, { TMPDIR: tmp })
      // The allowlist keeps the custom HOME/XDG directories the child sees...
      expect(env.HOME).toBe(home)
      expect(env.XDG_DATA_HOME).toBe(xdgData)
      expect(env.XDG_CONFIG_HOME).toBe(xdgConfig)

      const realXdgData = realpathSync(xdgData)
      const realXdgConfig = realpathSync(xdgConfig)
      const realHome = realpathSync(home)
      const profiles = [
        repairSandboxProfile(wt, { tempDir: tmp, env }),
        verifySandboxProfile({ tempDir: tmp, worktree: wt, env }),
      ]
      for (const profile of profiles) {
        // ...and the deny rules are derived from that same effective environment.
        expect(profile).toContain(`(deny file-read* (subpath "${realXdgData}/opencode/auth.json"))`)
        expect(profile).toContain(`(deny file-read* (subpath "${realXdgConfig}/opencode"))`)
        expect(profile).toContain(`(deny file-read* (subpath "${realHome}/.ssh"))`)

        for (const [name, target] of [
          ["XDG_DATA_HOME opencode auth", authPath],
          ["XDG_CONFIG_HOME opencode auth", configPath],
          ["custom HOME ssh key", sshPath],
        ] as const) {
          const result = runSandboxed(profile, `cat ${JSON.stringify(target)}`, { cwd: wt, env })
          expect(result.ok, `${name} must be denied by the sandbox`).toBe(false)
          expect(result.out).not.toContain(secret)
        }
      }
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  })
})
