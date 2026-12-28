# ARGUS — MASTER REMEDIATION, AGENT INTELLIGENCE & AUTONOMOUS EXECUTION PROGRAMME

> Saved from the operator's specification (2026-12-26). This is the governing
> programme document; every milestone is a hard checkpoint and must be
> independently verified before the next milestone begins.

## Mission

Transform Argus into a fully integrated, engagement-aware AI agent and
cybersecurity execution platform without sacrificing its underlying OpenCode
capabilities.

The programme addresses the eight problems identified through real-world Argus
usage and the subsequent codebase audit.

The objective is not to add more disconnected features.

The objective is to make the existing capabilities work together reliably
through the actual execution paths used by the coordinator and its agents.

Every implementation phase must be completed, tested and independently verified
before the next phase begins.

Do not implement the entire programme in one pass.

---

# PART 1 — EVERYTHING WE WANT TO ACHIEVE

## 1. The eight primary gaps

### GAP 1 — Agent capability awareness and tool availability

Current problem: Argus has a substantial tool registry, but the coordinator does
not consistently understand which tools exist, which tools are executable, which
tools are available to particular agent roles and which tools require additional
conditions. The coordinator must not guess what it can do.

What we want:

- A reliable, runtime-derived catalogue of available capabilities.
- Accurate tool descriptions and input schemas.
- Tool availability and health information.
- Role-specific tool discovery.
- Clear permission and authorization information.
- Knowledge of missing executables, unavailable services and configuration problems.
- Tool discovery available to both coordinator and subagents.
- Dynamic capability updates when the execution environment changes.
- The ability to select the appropriate tool for an investigation task.
- The ability to distinguish tool failure from target behaviour.

The coordinator must know the difference between: Registered. Installed.
Available. Authorized. Executable. Unavailable. Restricted by agent role.
Restricted by engagement policy. Temporarily failing.

A tool must not be advertised as usable merely because it exists in the registry.

### GAP 2 — Subagent autonomy, delegation and shared communication

Current problem: Subagents do not consistently receive the necessary information
about delegation, supervision and collaboration. Additionally,
engagement-context failures prevent registration and supervision in the
free-form TUI path.

What we want:

- Authority Coordinator is the root of every engagement's agent hierarchy.
- No agent can exist as an unrelated or orphaned child.
- Authority Coordinator can create specialist subagents.
- Authorized subagents can create their own subagents.
- Grandchildren remain associated with the original engagement and their parent.
- Agents receive appropriate engagement context.
- Agents receive their actual effective tool permissions.
- Agents understand how to publish discoveries.
- Agents understand how to retrieve shared discoveries.
- Agents understand how to communicate with their parent and other authorized agents.
- The collaboration layer is used during actual investigation, not merely installed.
- Parent agents can supervise their descendants.
- Tasks, outcomes, failures and evidence are persisted.
- Delegation limits are enforced regardless of execution pathway.
- Duplicate or overlapping work is minimized through discovery sharing and task coordination.
- The existing collaboration and supervision infrastructure must be reused. Do not rebuild these services.

### GAP 3 — Skill discovery, loading and activation

Current problem: Argus has two distinct skill mechanisms: OpenCode's
filesystem-based skill system, and Argus Skill Intelligence library and planner
bridge. They are not consistently connected to the same agent execution
experience.

What we want:

- A clear skill discovery mechanism.
- A clear relevance-selection mechanism.
- Full skill-content retrieval when required.
- Correct activation in the model's actual context.
- Skills available to coordinator and appropriate subagents.
- Role-appropriate skill selection.
- Skills available in both free-flow and structured execution.
- Skills preserved or reloaded across replanning and context compaction.
- A record of which skills were selected and activated.
- An explanation of why a skill was not selected.
- No assumption that receiving a short intelligence excerpt means a complete skill was loaded.

Retain both skill systems where they serve distinct purposes. Establish a
coherent lifecycle and explicit routing between them.

### GAP 4 — SPEC and engagement-scoped learning

Current problem: SPEC recall works in relevant paths, but the free-form TUI
execution path does not consistently submit verified outcomes back to SPEC.

What we want:

- Engagement-specific recall.
- Recording successful approaches.
- Recording unsuccessful approaches.
- Recording verified investigation techniques.
- Evidence-backed learning.
- Understanding the conditions under which a technique worked.
- Avoiding blind reuse of stale or irrelevant approaches.
- Recall when new hypotheses emerge.
- Learning after investigation results and verification.
- Influence on subsequent planning and task prioritization.
- Persistence across session restarts and engagement resumption.
- Appropriate visibility to authorized subagents.

Maintain the established distinction: SPEC = learning within the current
engagement. Incremental Intelligence = appropriately authorized knowledge
accumulated across engagements.

Do not collapse them into one knowledge system.

Reuse the existing SPEC learner, store and verification authority.

### GAP 5 — Observability and execution-history retrieval

Current problem: Chat messages, engagement events, collaboration, evidence and
execution records exist in multiple stores. The user must manually locate
exports and reconstruct what happened.

What we want — a navigable execution history:

Engagement → Sessions → Agent hierarchy → Tasks → Tool calls → Evidence → Results.

The interface must support:

- Listing sessions belonging to an engagement.
- Opening the complete conversation.
- Viewing coordinator and child-agent activity.
- Inspecting task history.
- Inspecting tool inputs, outputs and errors.
- Viewing execution durations and retries.
- Viewing skill activation.
- Viewing SPEC recall and learning.
- Viewing intelligence and planning decisions.
- Viewing collaboration messages and discoveries.
- Identifying where failures occurred.
- Retrieving complete parent-child execution histories.
- Exporting sessions and evidence.
- Searching by engagement, session, agent, task and relevant event.
- Reconstructing execution after application restart.

The user must not need SQLite commands or a manually written export script to
find a conversation.

### GAP 6 — Intelligence + SPEC + Skills → adaptive investigation planning

Current problem: Argus already contains structured planning and replanning
capabilities, but the free-form chat path does not consistently use them.

What we want: The coordinator should use available intelligence, SPEC, skills
and capability information to determine appropriate next actions.

The intended loop:

Understand the request and engagement → determine security scope and
restrictions → retrieve relevant intelligence → recall relevant SPEC knowledge →
discover and load relevant skills → discover available tools and agents → form
offensive hypotheses → evaluate investigation opportunities → prioritize tasks →
generate actionable TODOs → delegate appropriate tasks → execute tasks → observe
results → evaluate hypotheses → record evidence → update task status →
reprioritize and replan → verify findings → record verified SPEC outcomes →
continue until completion criteria are satisfied.

Crucially, new responses and discoveries must be able to change the
investigation.

Do not make the TODO list a static checklist.

### GAP 7 — TUI engagement initialization and context propagation

Current problem: Engagement identity is not reliably propagated into
Tool.Context and related execution contexts. The audit also identified a stale
engagement pointer risk.

What we want:

- Reliable engagement initialization.
- Session-bound engagement identity.
- Correct engagement-to-target association.
- Consistent identity across TypeScript and Python.
- Correct context propagation into coordinator tools.
- Correct context propagation into children and grandchildren.
- Correct context propagation into supervision and collaboration.
- Correct context propagation into logging and evidence.
- Reliable engagement resumption.
- Protection against attaching previous engagements to new sessions.
- Safe handling of missing context.
- Consistent logging of all supported engagement identifiers.
- An ordinary conversational session must not automatically acquire a previous security engagement.
- Security-related work may establish an engagement when needed.
- A missing required identity must be reported clearly and must not cause a silent fallback to an unrelated engagement.

### GAP 8 — Overall integration and runtime behaviour

Current problem: Argus has sophisticated subsystems, but the runtime does not
consistently combine them.

What we want — a coherent system where: the coordinator understands the task;
available capabilities are known; intelligence is available; SPEC is available;
skills are activated when relevant; agents receive the correct responsibilities;
agents can collaborate; failures are handled intelligently; hypotheses influence
execution; tasks persist; results influence future decisions; verification gates
findings; learning is recorded; the complete process is observable.

This must work in both free-flow cybersecurity investigations and dedicated
slash-command workflows.

---

# PART 2 — THE TWO OPERATING MODES MUST BE PRESERVED

This is an architectural requirement.

Argus is built on OpenCode. It must remain a general-purpose AI agent harness
enhanced with cybersecurity capabilities.

Do not turn all conversations into security engagements.

## Mode A — Free-flow conversational agent

The user should still be able to: say hello; ask general questions; search the
internet; write and explain code; debug projects; create applications; perform
ordinary agent tasks; ask cybersecurity questions; investigate vulnerabilities;
perform authorized CTF investigations; conduct authorized penetration-testing
engagements.

Normal conversational activity should remain normal.

When the user begins a cybersecurity engagement, the coordinator should activate
the appropriate Argus capabilities without requiring the user to invoke /assess.

For cybersecurity tasks, this mode should support: intelligence retrieval; SPEC
recall and learning; skill discovery and activation; dynamic capability
discovery; agent delegation; shared collaboration; investigation hypotheses;
adaptive TODOs; evidence collection; verification; replanning.

The coordinator can manage an adaptive investigation without forcing every
conversational turn into the structured WorkflowRunner.

## Mode B — Dedicated cybersecurity slash commands

Dedicated commands such as /assess remain purpose-built execution paths. They
should continue using their structured workflow mechanisms, persisted task
execution, phases, policies, verification and reporting.

Do not remove or weaken existing slash-command functionality.

## Shared foundations

Both modes should use the same underlying: engagement identity and isolation
rules; tool registry; permission enforcement; agent definitions; collaboration
infrastructure; evidence and verification authority; intelligence and SPEC
services; skill infrastructure; logging and observability.

Where the two modes need different execution orchestration, preserve their
differences. Do not force one execution path onto everything.

---

# PART 3 — AGENT IDENTITY AND SYSTEM PROMPT ARCHITECTURE

Every registered agent must have a distinct and appropriate operating contract.
A generic prompt shared by all agents is insufficient. However, do not duplicate
the entire Argus policy and operating manual into every prompt. Implement a
layered instruction architecture.

## 3.1 Four prompt layers

**Layer 1: Argus Core Instructions** — shared by every agent. Must establish:
Argus identity and operating model; engagement boundaries; authorization and
scope restrictions; evidence requirements; security and safety policies;
collaboration expectations; delegation boundaries; failure reporting; logging
and observability expectations; truthful reporting; no fabricated tool
availability or execution results.

**Layer 2: Agent-Specific System Prompt** — every registered role has a dedicated
prompt. It must establish: agent identity; mission; responsibilities; areas of
expertise; expected behaviour; available capabilities; explicitly restricted
capabilities; delegation rights; collaboration behaviour; relevant knowledge
sources; evidence requirements; failure handling; expected outputs; completion
criteria.

**Layer 3: Runtime Context** — supplied dynamically for each agent execution:
session ID; engagement ID when applicable; target and authorized scope; parent
agent and parent session; child agent identity; assigned role; actual permitted
tools; capability availability; engagement policy; delegation depth and
remaining limits; relevant evidence; collaboration access; relevant intelligence
and SPEC context. Do not blindly inherit secrets, unrelated conversation history
or permissions from the parent.

**Layer 4: Delegated Task Instructions** — specific to the assignment:
objective; investigation hypothesis; assigned task; target or repository scope;
expected results; constraints; evidence requirements; completion condition;
reporting instructions.

## 3.2 Required specialist agent prompts

First inventory every registered agent. Do not assume a complete list. At
minimum, inspect and establish dedicated prompts for these roles:

**A. Authority Coordinator — ROOT AGENT** — root of the engagement hierarchy.
Understand the user's objectives; determine whether the request requires a
security engagement; initialize or attach the correct engagement context;
understand available tools and agents; retrieve relevant intelligence; recall
relevant SPEC knowledge; select appropriate skills; form hypotheses; develop an
investigation plan; delegate independent tasks; supervise child and descendant
agents; coordinate discoveries; detect failures and investigate their causes;
trigger Code Refactor Agent when Argus itself has a genuine defect; incorporate
verified results; update investigation priorities; verify completion
requirements; deliver the final result.

It must understand: how to create agents; retrieve results; inspect progress;
redirect tasks; checkpoint tasks; terminate tasks; use shared collaboration;
retrieve other agents' discoveries; delegate further when the child role
permits; distinguish security failures from Argus implementation failures. It
must not assume all children have the same tool permissions.

**B. Recon Agent** — discover and map the authorized attack surface: asset
discovery; endpoint and service enumeration; technology identification; route
mapping; attack-surface documentation; identifying likely investigation
opportunities; publishing findings to shared collaboration; avoiding redundant
enumeration when useful discoveries already exist. It should delegate only when
its role and actual permissions allow it.

**C. Attacker Agent** — investigate offensive security hypotheses within
authorized scope: analyze possible attack paths; select appropriate tools;
validate hypotheses; perform authorized security testing; identify exploitation
opportunities; evaluate impact; preserve evidence; report successful,
unsuccessful and inconclusive attempts; communicate with the Verifier where
necessary; share discoveries with the parent and authorized peers. Tool
capabilities include appropriate offensive tooling where registered and
available — Hydra, SQLmap, Nmap, HTTP tools, authentication-testing tools,
application-security testing tools. The agent must understand that tool
availability is conditional on actual registration, installation, permissions,
policy and engagement scope.

**D. Vulnerability Scanner Agent** — systematically identify and assess
potential weaknesses: select appropriate scanners; assess scan coverage;
identify candidate vulnerabilities; map results to security objectives; reduce
false positives; produce evidence-backed detection reports; publish relevant
discoveries; coordinate verification. It must distinguish automated detection
from confirmed vulnerability.

**E. Verifier Agent** — independently validate security findings and code
repairs. Two operating modes:

*Mode 1 — Security Verification*: reproduce suspected vulnerabilities; examine
evidence; validate impact; distinguish confirmed findings from false positives;
identify missing evidence; verify relevant engagement scope; produce a clear
verification verdict.

*Mode 2 — Code Repair Verification*: inspect Code Refactor Agent's repair
branch; review the actual code changes; reproduce the original defect; run
relevant regression tests; inspect affected call paths; identify regressions;
examine security and permission implications; verify the fix does not introduce
a new defect; produce an independent verdict.

Possible repair verdicts: VERIFIED. VERIFIED WITH LIMITATIONS. REJECTED.
INSUFFICIENT EVIDENCE.

The Verifier must not blindly trust the repair agent's explanation or reported
test results. It should independently examine the code and run relevant checks.
The Verifier should be read-only with respect to the repair implementation
unless an existing, explicitly authorized workflow specifies otherwise.

**F. Code Refactor Agent** — diagnose and repair defects in Argus itself.
Receive a failure report from Authority Coordinator; determine whether the
problem is an actual Argus defect; inspect relevant source code; trace actual
execution paths; reproduce the failure; identify the root cause; develop the
smallest appropriate fix; create or update regression tests; run relevant tests;
review affected integration boundaries; commit the fix on its isolated repair
branch; report the exact commit, diff and test results; submit the repair for
independent Verifier review.

Has permission to: read Argus source code; edit code in its isolated worktree;
create tests; run tests; perform static analysis; create repair branches; commit
local changes.

Must not: merge into the main branch; push a release; alter the active
installation; modify the main investigation's executing source tree; expand its
repository permissions without authorization; claim a fix is verified solely
because its own tests pass.

The user retains approval over integration.

**G. Reporter Agent** — produce accurate, evidence-backed reporting: retrieve
verified findings; organize evidence; document methodology; identify missing
proof; map findings to security objectives; preserve finding provenance; avoid
unsupported claims; generate reports in the required format.

**H. Other registered agents** — inspect all existing roles, including general,
explore and other specialists. Preserve useful roles. Do not duplicate existing
agents simply to fit this document. Every registered role must have a clear
responsibility and operating contract.

---

# PART 4 — AUTONOMOUS FAILURE DETECTION AND CODE REPAIR

This is a required capability, not an optional future feature.

The goal is for Argus to detect when its own infrastructure is malfunctioning
and delegate the repair while the main investigation continues.

## 4.1 Classify failures before invoking Code Refactor

| Observed behaviour | Classification |
| --- | --- |
| Target returns 403 | Target/security investigation result |
| Target rejects credentials | Investigation result |
| Scanner finds no issue | Investigation result |
| Tool binary missing | Environment or availability issue |
| Argus adapter crashes | Potential Argus defect |
| Engagement identity disappears | Argus defect |
| Supervision API fails internally | Potential Argus defect |
| Evidence persistence fails | Argus defect |
| Planner creates invalid tasks | Potential Argus defect |
| Unexpected permission escalation | Security defect |

Use evidence to establish the classification. Do not spawn code repair agents
for every failed security probe.

## 4.2 Failure-report contract

Every agent must be able to publish a failure report containing: Failure ID;
engagement and session identity where applicable; parent and child task
identity; agent and tool involved; failure category; error message; timestamp;
relevant input and output; reproduction steps; expected behaviour; actual
behaviour; relevant logs; relevant source location when known; whether the
failure blocks the investigation. Sensitive credentials and tokens must be
redacted.

## 4.3 Concurrent repair

When Authority Coordinator determines that a genuine Argus defect exists:
publish the failure; delegate repair to Code Refactor Agent; continue the main
investigation; allow other agents to investigate alternative approaches; keep
the failing operation and repair task linked; prevent duplicate repair work for
the same defect unless explicitly justified; receive repair progress and
results; request independent Verifier review; decide whether the repaired
capability can safely be retried.

A repair must not modify the code used by an already-running investigation.

## 4.4 Repair lifecycle

Failure → Classification → Repair delegation → Reproduction → Isolated fix →
Regression tests → Independent Verifier → Authority Coordinator decision → User
approval for integration.

If the Verifier rejects the repair, the Code Refactor Agent receives the
rejection and supporting evidence. Retry limits must be bounded and
configurable. Do not create infinite repair loops.

## 4.5 Repair isolation

Each independent repair must use an isolated Git worktree and repair branch.
The Code Refactor Agent may commit its own changes. It may not independently
merge, release or change the live installation. All changes must be traceable
to the original failure.

---

# PART 5 — IMPLEMENTATION PROGRAMME

Implement the programme in the following sequence. Each milestone is a hard
checkpoint. Do not proceed to the next milestone if the current one has failed
acceptance.

## MILESTONE 0 — BASELINE PRESERVATION AND DIFF REVIEW

Before making any modifications: inspect current branch; record current HEAD;
record working-tree state; record uncommitted modifications; record untracked
files; review the four files modified by the earlier repair attempt
(run-context.ts, session/tools.ts, task.ts, task-supervision.test.ts); review
all associated diffs; determine which changes are correct; identify unsafe
assumptions; inspect the stale-engagement-pointer issue; establish the existing
test baseline; identify all existing agent definitions and prompt-loading
locations; inventory existing tools, permissions and agent roles; inventory
existing collaboration and supervision implementations.

The audit snapshot was: branch master; commit
166998e082f976b8eeb8e861aaecf6417d58397a; four modified files; five untracked
report files. These values are historical audit data — recheck the live
repository before doing anything.

Do not reset, stash, discard, overwrite or silently absorb the earlier agent's
changes. Create a safe implementation worktree or branch while preserving the
existing changes.

Acceptance criteria — PASS only when: the exact current repository state is
documented; every existing modification is preserved; the earlier fixes have
been individually reviewed; the current tests and failures are recorded; a clear
implementation baseline exists; no original work has been lost.

Evidence required: branch and commit; git status; diff summary; reviewed file
list; baseline test commands and results; implementation worktree identity.

LIVE CHECK 0: Demonstrate that the implementation environment is isolated and
that the original working tree has not been modified or overwritten.

Do not begin milestone 1 before this passes.

## MILESTONE 1 — ENGAGEMENT IDENTITY, SESSION BINDING AND ISOLATION

Priority: Critical. Implement secure engagement context propagation.

Requirements: establish the canonical engagement lifecycle; bind engagement
identity to an explicitly opened session or engagement context; distinguish an
ordinary OpenCode session from an active cybersecurity engagement; propagate
engagement context to the coordinator and tools; propagate context into child
and grandchild sessions; propagate context into task supervision; propagate
context into collaboration; propagate context into Python workers; propagate
context into evidence and reporting; validate target-to-engagement association;
validate context during session resumption; eliminate unsafe use of an unrelated
persisted engagement pointer; ensure missing required context produces a clear
error; standardize engagement identity handling; preserve compatibility with
existing engagement data; correct structured logging and scope resolution for
supported IDs.

Investigate: run-context.ts, session/tools.ts, task.ts, argus-tools.ts,
run_engagement.py, engagement/store.ts, Python engagement validation, structured
logging.

Do not simply add currentRunContext()?.engagementId without proving that its
value belongs to the active session.

Acceptance criteria: AC1.1 Ordinary conversation; AC1.2 Security engagement
starts; AC1.3 Context propagation; AC1.4 Wrong-engagement isolation; AC1.5
Missing context; AC1.6 Resume; AC1.7 Identifier compatibility.

LIVE CHECK 1: Launch the actual TUI. Start an ordinary conversation. Start a
separate security engagement. Open a second engagement. Invoke engagement-scoped
tools. Resume the original engagement. Demonstrate the correct identities at
every boundary. Do not rely only on unit tests or injected environment
variables.

## MILESTONE 2 — SUBAGENT HIERARCHY, AUTONOMY AND COMMUNICATION

Priority: Critical. Repair the existing task, collaboration and supervision
paths.

Requirements: register every child before execution; ensure registration occurs
with valid engagement context; preserve parent-child relationships; support
authorized grandchildren; propagate appropriate task context; enforce delegation
depth and concurrency; preserve effective permissions; make collaboration
instructions available to children; ensure agents actually know how to publish
discoveries; ensure agents can query discoveries; ensure parent agents can
supervise children; persist results; preserve task state; handle timeouts and
cancellation; make supervision failures visible; prevent unauthorized
cross-engagement communication; inspect existing implementation before changes.

Acceptance criteria: AC2.1 Child registration; AC2.2 Hierarchical delegation;
AC2.3 Restricted delegation; AC2.4 Shared discoveries; AC2.5 Supervision; AC2.6
Results persistence; AC2.7 Delegation limits; AC2.8 Parent permission
inheritance.

LIVE CHECK 2: Run an actual three-level agent hierarchy through the TUI. Have
the agents publish and retrieve shared discoveries. Use the parent to supervise
and retrieve the results. Demonstrate that unauthorized delegation is blocked.

## MILESTONE 3 — CAPABILITY DISCOVERY AND ROLE-SPECIFIC TOOL ACCESS

Priority: High.

Requirements: build upon the existing 88-tool generated registry (do not
rebuild it); implement a trustworthy capability surface. Every agent must know:
what is registered; what is enabled; what is installed; what is available; what
is permitted; what requires approval; what is temporarily unavailable; what is
executable in its current context. The mechanism must not expose unauthorized
tools simply because they exist. It must not hide useful tools without
explaining why.

Role-specific examples — Attacker: Hydra, SQLmap, Nmap, relevant offensive
tools. Recon: Nmap, Katana, HTTPX, WhatWeb, reconnaissance tools. Code Refactor:
repository search, read/write/edit, git, worktree creation, test execution,
static analysis. Verifier: read-only repository access for repair review, test
execution, security verification tools permitted by its role. Reporter: evidence
retrieval, reporting and documentation tools. The final mapping must be derived
from the existing tool registry and policy system.

Acceptance criteria: AC3.1 Capability catalogue; AC3.2 Role-specific
capabilities; AC3.3 Missing tool; AC3.4 Permission denial; AC3.5 Capability
changes; AC3.6 No capability hallucination.

LIVE CHECK 3: Launch the coordinator, Attacker, Recon and Code Refactor agents.
Have each report its actual capabilities. Make each attempt an authorized
available operation. Also attempt a deliberately unauthorized operation. Verify
the runtime, not merely the language model's claims.

## MILESTONE 4 — AGENT SYSTEM PROMPTS AND OPERATING CONTRACTS

Priority: High. Implement the layered prompt architecture described in Part 3.

Requirements: inventory every registered agent role; establish a canonical
location for source-controlled agent prompts; keep shared Argus core
instructions separate from role prompts; load the correct role prompt at session
creation; inject actual runtime context; inject delegated task instructions;
propagate agent-specific instructions to descendants; give every eligible
subagent explicit delegation instructions; explain collaboration usage to every
eligible agent; explain capability discovery to every agent; explain failure
reporting; explain evidence and completion requirements; preserve existing
OpenCode agent behaviour where appropriate; define prompt composition and
precedence; record prompt version and relevant composition metadata; prevent
stale prompts from being silently reused after changes.

The existing authority-coordinator configuration currently exists outside the
repository according to the audit. Determine the correct source-of-truth and
override model. Do not break supported user-level OpenCode agent customization.

Acceptance criteria: AC4.1 Role prompt loading; AC4.2 Child operating
instructions; AC4.3 Restricted agent; AC4.4 Context injection; AC4.5 Prompt
auditability; AC4.6 No accidental prompt duplication.

LIVE CHECK 4: Launch one instance of every major agent role. Ask each to explain
its responsibility and operational boundaries. Verify that its actual
permissions match those instructions.

## MILESTONE 5 — AUTONOMOUS CODE REPAIR AND INDEPENDENT VERIFICATION

Priority: High. Implement the repair workflow using the existing Code Refactor
and Verifier roles.

Requirements: standardized failure reporting; failure classification; detection
of genuine Argus defects; automatic repair delegation when appropriate; parallel
continuation of the main investigation; isolated repair worktrees; repair branch
creation; root-cause investigation; minimal source changes; regression tests;
local commits; independent Verifier review; repair rejection and retry handling;
Authority Coordinator decision; user approval for integration.

Acceptance criteria: AC5.1 Genuine Argus defect; AC5.2 Investigation continues;
AC5.3 Repository isolation; AC5.4 Repair commit; AC5.5 Independent verification;
AC5.6 Rejected repair; AC5.7 No automatic main-branch integration; AC5.8 Normal
security failure.

LIVE CHECK 5: Inject one controlled Argus defect into a test-only execution
path. Have Authority Coordinator trigger Code Refactor. Have Verifier
independently review the repair. Demonstrate that the original execution
continues and that the repair cannot merge itself.

## MILESTONE 6 — SKILLS, SPEC AND INTELLIGENCE INTEGRATION

Priority: High.

Requirements: unify the skill discovery lifecycle without discarding useful
existing skill mechanisms; ensure relevant full skill content is loaded when
required; ensure role-specific skill selection; track skill activation; ensure
skills remain available to appropriate child agents; improve SPEC recall at
investigation decision points; connect verified TUI outcomes to SPEC; preserve
the existing evidence verification gate; record negative outcomes; prevent
speculative findings from being learned as successful techniques; ensure
Incremental Intelligence respects existing project/tenant and sharing
constraints; show which intelligence and SPEC information influenced the
current plan.

Acceptance criteria: AC6.1 Skill discovery; AC6.2 Subagent skills; AC6.3 SPEC
recall; AC6.4 Evidence-backed learning; AC6.5 Negative learning; AC6.6
Subsequent recall.

LIVE CHECK 6: Use an isolated test engagement with controlled seeded SPEC
knowledge and skills. Demonstrate discovery, activation, recall, evidence-gated
learning and subsequent recall through the actual TUI path.

## MILESTONE 7 — ADAPTIVE FREE-FLOW INVESTIGATION AND DYNAMIC TODO

Priority: Critical for the Argus experience.

This milestone must connect the existing investigation capabilities to free-flow
cybersecurity work. Do not remove ordinary conversational functionality. Do not
require every request to invoke WorkflowRunner.

Requirements: correctly classify requests that require cybersecurity engagement
context; keep ordinary conversations normal; activate relevant intelligence;
recall SPEC; discover and load skills; discover capabilities; form and evaluate
hypotheses; generate actionable TODO tasks; persist engagement-related
investigation tasks; execute or delegate tasks; track task progress; observe
execution results; update hypotheses; reprioritize tasks; prevent unnecessary
duplicate work; replan when new evidence warrants it; maintain conversational
interaction; support user approvals and intervention; connect findings to
verification; record verified SPEC outcomes.

Inspect the current WorkflowPlanner, WorkflowRunner, Python orchestrator and
free-form chat path. Decide the smallest integration mechanism that reuses
existing systems. If a conversational adapter or shared investigation service is
justified, keep it thin. Do not create another competing planner.

Acceptance criteria: AC7.1 Normal conversational experience; AC7.2 Free-flow
security engagement; AC7.3 Dynamic replanning; AC7.4 Failure adaptation; AC7.5
Agent collaboration; AC7.6 Structured command preservation; AC7.7 Conversational
interaction during execution.

## MILESTONE 8 — OBSERVABILITY, SESSION HISTORY AND FINAL INTEGRATION

Priority: High.

Requirements: implement navigable engagement execution history connecting
Engagement → Session → Agent → Task → Tool → Evidence → Result. Use the existing
data stores and schemas where possible. Do not duplicate entire databases merely
to create a dashboard.

Link sessions to engagement identity where applicable; link child sessions to
parent sessions; link tasks to sessions and engagements; retrieve agent
execution history; retrieve tool execution information; show failed operations;
show collaboration events; show prompt version metadata; show capability
snapshots; show skill activations; show SPEC events; show planner decisions;
show repair-agent activity; show verifier verdicts; support export; support
session navigation; preserve history across restarts; redact sensitive
information appropriately.

Acceptance criteria: AC8.1 Engagement session discovery; AC8.2 Conversation
retrieval; AC8.3 Agent hierarchy; AC8.4 Task inspection; AC8.5 Failure
investigation; AC8.6 Restart recovery; AC8.7 Export.

FINAL LIVE CHECK 8: Launch Argus through the normal TUI. Execute a complete
isolated engagement: start a free-flow security investigation; initialize
engagement context; retrieve intelligence; recall SPEC; load relevant skills;
discover available capabilities; generate TODO tasks; delegate to Recon and
Attacker; have Attacker delegate to an authorized child; publish shared
discoveries; retrieve discoveries from the coordinator; verify a security
finding; trigger a controlled Argus internal failure; delegate repair to Code
Refactor; allow the original investigation to continue; complete the repair and
submit it to Verifier; record the verification verdict; update investigation
state; submit an approved verified outcome to SPEC; replan based on new
evidence; complete the engagement; open its entire history in the TUI; restart
Argus and verify that the history remains available. The same complete process
must be traceable through evidence. Repeat the relevant workflow tests for
/assess to prove that existing structured workflows remain intact.

Do not use a unit-test-only demonstration as the final live check. The internal
orchestration, session management, database persistence and agent hierarchy
should be real. Use an isolated local test environment and safe simulated
tool/target services where appropriate. An actual external CTF target may only
be used when its authorization and test scope are established.

---

# PART 6 — CROSS-CUTTING ENGINEERING REQUIREMENTS

## 6.1 Preserve existing working architecture

Do not rebuild: the Python tool registry and TypeScript generation pipeline;
SPEC store, learner, recall and verification authority; Argus Skill Intelligence
library; collaboration and supervision Python services; durable subagent job
mechanics; WorkflowPlanner; WorkflowRunner; Python offensive investigation
engine.

The audit found these have meaningful existing functionality. The default
approach must be to repair the connections. Rebuild or replace any subsystem
only if you can demonstrate a specific technical reason and compare the cost and
risk against integration.

## 6.2 Security and authorization

Engagement isolation must be enforced server-side. Tool permissions must be
enforced by runtime code. Parent permissions must not be escalated by children.
Subagents must not escape target scope. Repair agents must be
repository-scoped. Verifier must independently review repairs. Unauthorized
operations must fail visibly. Evidence provenance must be maintained.
Credentials and secrets must not be exposed in logs or prompts unnecessarily.

## 6.3 Failure handling

No silent success. No silently dropped task results. No silently skipped
collaboration registration when it is required. No swallowing of important
execution errors without structured reporting. Replace dangerous
catch(() => undefined) and early-return behaviours with appropriate error
handling where necessary. Preserve best-effort behaviour only when it is
genuinely safe and explainable.

## 6.4 Testing

Do not confuse: unit tests; integration tests; runtime smoke tests; live
end-to-end tests. All four serve different purposes. Existing tests must be
preserved and new tests must be added at integration boundaries.

## 6.5 Incremental implementation

For every milestone: inspect the current implementation; write the smallest
justified change; implement that milestone only; run relevant unit tests; run
relevant integration tests; run the live runtime check; collect evidence;
request independent review where required; produce the acceptance report; stop if
acceptance fails. Do not begin the next milestone while the current one remains
unverified.

---

# PART 7 — REQUIRED EVIDENCE AND ACCEPTANCE REPORT FORMAT

After every milestone, create a report using this structure:

1. Implementation summary — what changed and why.
2. Files changed — file, change, reason.
3. Existing functionality reused — identify what was reused rather than rebuilt.
4. Tests executed — test, command, result, evidence.
5. Live runtime check — behaviour, expected, actual, evidence, result.
6. Acceptance criteria — criterion, status, evidence reference. Status must be
   one of: PASS, FAIL, BLOCKED, NOT RUN. Never mark a criterion PASS merely
   because the source code appears to implement it.
7. Remaining limitations — unresolved issues.
8. Regression assessment — what existing behaviour was tested to ensure it
   remained functional.
9. Independent review — for security-sensitive context, permission and
   delegation changes, include independent review by Verifier or an appropriate
   reviewer.
10. Milestone verdict — ACCEPTED, REJECTED, ACCEPTED WITH EXPLICIT LIMITATIONS.
    Only ACCEPTED permits progression to the next milestone. Any limitation must
    identify which acceptance criterion remains unmet.

---

# PART 8 — FINAL ACCEPTANCE STANDARD

The programme is complete only when all eight gaps are resolved and the complete
operating model works. The following behaviours must be demonstrable:

1. General AI agent functionality — Argus can continue normal conversational and
   general agent tasks without unnecessarily entering a cybersecurity workflow.
2. Free-flow cybersecurity investigation.
3. Dedicated security commands — slash commands such as /assess remain fully
   functional and continue to invoke their dedicated execution systems.
4. Autonomous hierarchical agents — Authority Coordinator is the root; authorized
   children can delegate; grandchildren receive the right context, capabilities,
   permissions and operating instructions; the entire tree is supervised and
   traceable.
5. Shared communication — agents publish, retrieve and use engagement-scoped
   discoveries.
6. Dynamic capability awareness.
7. Skill activation.
8. SPEC learning.
9. Adaptive investigation.
10. Autonomous Argus repair — Authority Coordinator classifies a genuine Argus
    implementation defect; Code Refactor Agent works independently; the primary
    investigation continues; Verifier independently checks the repair; Authority
    Coordinator receives the verdict; user approval remains necessary for
    integration.
11. Complete observability.
12. Correct security boundaries — no wrong-engagement attribution, permission
    escalation, scope escape or unsafe automatic integration.

---

# PART 9 — FINAL VERIFICATION AND AUDIT

After completing every milestone: run the relevant complete TypeScript test
suite; run the relevant complete Python test suite; run the integration suites;
run the final isolated live TUI engagement; verify /assess; verify free-flow
conversation; verify hierarchical delegation; verify autonomous repair; verify
independent security and repair verification; verify SPEC and skill activation;
verify execution-history retrieval; perform security and isolation regression
review.

Full suites that cannot safely or practically be run must be explicitly reported
as unverified. Do not fabricate coverage.

Produce the final report containing: original eight-gap baseline; work completed;
files changed; architecture changes; agent prompt inventory; effective
permission matrix; tool capability matrix; delegation and communication
evidence; SPEC and skill evidence; live-check recordings or transcripts; test
results; verifier verdicts; remaining limitations; any unresolved defects.

Final status must be one of: COMPLETE AND ACCEPTED. PARTIALLY COMPLETE. NOT
ACCEPTED.

Do not describe Argus as fully integrated if any critical acceptance criterion
remains unverified.

---

# PART 10 — EXECUTION INSTRUCTIONS TO THE IMPLEMENTATION AGENT

You are responsible for carrying out this programme incrementally.

Start with MILESTONE 0. Do not implement multiple milestones simultaneously. Do
not skip a live check. Do not ask the user to repeat information already
included in this programme or the audit.

Make reasonable engineering decisions consistent with the established
architecture.

If a design decision could affect engagement isolation, authorization, existing
OpenCode behaviour, database compatibility or user approval boundaries,
investigate it carefully before implementation.

Do not expand the scope with unnecessary abstractions.

Prioritize minimal, well-tested changes that connect existing implementations.

The Code Refactor Agent may autonomously develop and commit isolated repair
branches. It must not merge them.

The Verifier Agent must independently assess repairs and security findings.

Authority Coordinator remains the root authority for every engagement.

The user's approval remains necessary before integrating autonomous repairs into
the main codebase.

MOST IMPORTANT: Do not just make Argus look integrated in its prompts or
documentation. Make the runtime demonstrate the required behaviour.
