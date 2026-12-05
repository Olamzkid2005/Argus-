---
name: pt-dynamic-run
description: Stage 4 — the LOCAL EXECUTOR. Runs the /pt-dynamic-plan runbook from this machine (the alternative to the human running the tools), resolving each case's tool via environment/tool-registry.md to a local binary / Docker container / MCP call, enforcing scope + the auto-exec ceiling, and writing the identical dynamic/evidence/<TC>/ structure the human would. Use AFTER /pt-dynamic-plan (with a configured /pt-tools registry), BEFORE /pt-dynamic-analyze. Trigger phrases: "run the test plan", "execute the runbook locally", "auto-run the cases", "uruchom plan lokalnie", "wykonaj testy agentem".
---

# /pt-dynamic-run — Local Executor (Stage 4)

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Execute the `dynamic/test-plan.md` runbook **from this machine** — the **alternative to the human**
running the tools. For each eligible `TC-NNN`, resolve `case.tool` via `environment/tool-registry.md`
to a concrete backend (local binary / Docker container / MCP call), **enforce scope + the auto-exec
ceiling at run time**, run it, and write the **identical** `dynamic/evidence/<TC>/` structure a human
would (raw output + `run.md`). Then hand to `/pt-dynamic-analyze` — which is unchanged, because it
reads evidence and does not care who produced it. This skill fills exactly the seam the human fills.

## When to use, when to skip

- **Use** after `/pt-dynamic-plan` has written the runbook AND `/pt-tools` has configured a registry,
  when you want the agent (not the human) to run the cases.
- **Skip** — and let the human run the cases — when there is no registry, when the operator prefers
  manual execution, or for cases the registry can't reach. Manual and local execution are
  interchangeable at the evidence seam; you may even split a runbook between them.

## Initial Response

- **With `<engagement-id>`**: proceed to Step 0.
- **Without**: print `Usage: /pt-dynamic-run <engagement-id> [--only TC-NNN,...] [--dry-run].` and STOP.

## Inputs

- **`dynamic/test-plan.md`** — **[blocking]** (the `planned` cases to run).
- **`environment/tool-registry.md`** — **[blocking]** (tool → backend resolution + auto-exec policy). Absent ⇒ STOP: run `/pt-tools` first or execute manually.
- **`scope.md`** — **[blocking]** (RoE; `destructive_policy` and in-scope assets `A-NNN` / `Exclusions` — enforced per case).
- **`target-profile.md`** — *[optional]* (network reachability hints).
- **`environment/secrets.env`** (`tool-registry` `secrets_ref`) — *[optional]* — sourced into the run-time
  env; commands/args reference `$U<n>` (= scope account `U-00<n>`) / `${TOKEN}`; only names go into `run.md`, never values (`tool-registry-schema` §4.1).

## Process

### Step 0: Validate + resume (never fail the whole session)
Validate the plan, registry, and scope against their schemas. Re-read `scope.md` and confirm the
plan frontmatter `destructive_policy` still equals `scope.destructive_policy` (a mismatch is a stop).
**Resume:** act **only on `planned` cases** (or the `--only` subset) — skip anything already
`run`/`captured`/`analyzed`, or any case with evidence already present; `blocked` is **sticky** (a
retry needs a re-plan or the human, never an auto-rerun here). Re-probe registry availability — a tool
that vanished since `/pt-tools` degrades that case to `blocked: tool-unavailable`, it does not abort the run.

### Step 1: Per case — gate BEFORE running (do-no-harm, machine-enforced)
For each eligible case, in plan order (sequential — one at a time), decide eligibility:
1. **Scope check (hard).** Resolve the command/`args`, extract the target host, and **refuse** unless it
   is an in-scope `A-NNN` and not an `Exclusions` host. A violation blocks the case; it never runs.
2. **Policy cap (hard).** Compute the effective ceiling `min(auto_exec_policy, tool.safety_ceiling,
   destructive_policy)`. `safety_class` above it ⇒ `blocked: over-auto-policy` (or `blocked: policy`
   if it exceeds `destructive_policy` itself) — left for the human.
3. **Confirm gate.** Any `intrusive` case, or `confirm: true`, or a tool with `auto_exec: false` ⇒
   **pause and ask the operator** (interactive tool). On approval, record `confirmed_by`/`confirmed_at`.
   No approval ⇒ `blocked`, not run. Intrusive is never silently auto-run (registry §3).
4. **Backend resolve.** Map `case.tool` → registry entry → invocation: `local` runs `command`;
   `docker` wraps it as `docker run --rm -v <evidence_path>:<evidence_mount> --network <net> <image> …`;
   `mcp` maps the case `args` through `arg_template` (no `args` ⇒ `blocked: needs-args`).

`--dry-run` stops here: report the per-case decision (would-run / blocked+reason) without executing.

### Step 2: Execute + capture (fill the human's slot exactly)
Run the resolved invocation with a timeout and constrained network. Create `dynamic/evidence/<TC>/`
and save: **raw output verbatim** (tool-native `.json`/`.txt`, or `req.http`+`resp.http`, or
`screenshot.png`) + **`run.md`** with `executor: agent`, `backend`, the concrete `image`/`bin`/`server`,
`exit_code`, `duration`, the actual command/args (any deviation), and — for confirm cases — the
authorization. Source `secrets_ref` into the child env only (`$U<n>` = account `U-00<n>`); record only
the secret's **name**, never its value; a referenced-but-undefined placeholder ⇒ `blocked:
precondition` (never run with an empty credential). Flip the case `status → run` **only** — evidence is dropped; `pt-dynamic-analyze` is
the sole writer of `captured`/`analyzed` (this is exactly the human executor's write-ownership).

### Step 3: Session log + handoff
Write/append `dynamic/run-log.md` (audit: cases run, and each `blocked`/`skipped` with its reason).
Do **not** set verdicts, file findings, or touch the ledger — that is `/pt-dynamic-analyze`. Hand off.

## Outputs

- `dynamic/evidence/<TC>/` — raw outputs + `run.md` (`executor: agent`), one dir per executed case.
- Updated `dynamic/test-plan.md` — executed cases `status → run`; ineligible cases `status → blocked` + reason.
- `dynamic/run-log.md` — session audit (run / blocked / skipped, with reasons; shape in `foundation/artifact-templates.md`).

## Handoff

The blocked/confirm-gated cases (if any) go to the human; then analyze the captured evidence:

```bash
echo -n "/pt-dynamic-analyze <engagement-id>" | pbcopy 2>/dev/null || echo -n "/pt-dynamic-analyze <engagement-id>" | clip.exe 2>/dev/null || echo -n "/pt-dynamic-analyze <engagement-id>" | xclip -selection clipboard 2>/dev/null || true
```

```
✓ executed: <n> captured · blocked: <b> (over-policy:<p> unavailable:<u> needs-args:<a> out-of-scope:<s>) · confirm-gated: <g>

Next step:
  → (blocked/gated cases) HUMAN runs them, saves to dynamic/evidence/<TC>/
  → /pt-dynamic-analyze <engagement-id>   (✓ copied to clipboard)
```

## Relationship to other skills

- **Upstream:** `/pt-dynamic-plan` (the runbook) + `/pt-tools` (the registry). It is the alternative to the human execution step in `METHODOLOGY.md` §6/§10.
- **Downstream:** `/pt-dynamic-analyze` — reads the evidence identically whether the human or this skill produced it. Together they keep the plan → run → analyze → re-plan loop.

## Interactive prompts — host-agnostic

Use whichever interactive-question tool the host exposes (`AskUserQuestion` / `ask_question` /
plain-message fallback) for every confirm gate. Never approve an intrusive/`confirm` case on the
agent's own say-so — the authorization must come from the operator and be recorded in `run.md`.

## Critical guardrails

- **Scope is machine-enforced.** Parse every command/`args`, extract the target, hard-refuse anything not in `A-NNN` or inside `Exclusions` — before running.
- **Auto-exec ceiling holds.** `min(auto_exec_policy, safety_ceiling, destructive_policy)`; **every `intrusive` case is a human confirmation gate**, even under `full-exploit`.
- **Evidence parity.** Produce the exact `dynamic/evidence/<TC>/` shape the human would — `run.md` (`executor: agent`) + raw output, `status → run` only — so `/pt-dynamic-analyze` is untouched and owns `captured`/`analyzed`.
- **Idempotent + degrade, don't abort.** Act only on `planned` cases (`blocked` is sticky); block a single case on any failure/unavailability rather than failing the session.
- **Secrets never leak.** Inject as environment; record only the reference, never the value.

## What this skill does NOT do

- Does not set verdicts, file findings, promote/close Potentials, or write the ledger (that's `/pt-dynamic-analyze`).
- Does not plan new cases from scratch (`/pt-dynamic-plan`) or run the review gate / report.
- Does not run out-of-scope, run intrusive without confirmation, install tools, or write to `context/archive/`.

## References

- Runbook + evidence intake: `context/foundation/dynamic-test-plan-schema.md` (§4 blocked reasons, §5.2 `args`, §5.3 `executor`).
- Backend resolution + auto-exec policy: `context/foundation/tool-registry-schema.md` (§3–§4). Tools: `foundation/tool-catalog.md` (`id`).
- Downstream: `context/foundation/test-objectives-schema.md` §5 (verdict mapping, done by `/pt-dynamic-analyze`).
