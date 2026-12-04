# ARGUS — Comprehensive Architecture Improvement & Implementation Plan

*Source integration programme: S3–S12*

**Implementation brief for the Argus AI coding agent**

## 1. Mission and operating philosophy

Evolve Argus into a reliable, autonomous, model-independent cybersecurity assessment harness by incorporating the strongest engineering principles from sources S3–S12.

This is not a request to copy existing tools, repositories, research papers or implementations. Extract useful architectural principles, adapt them to Argus, and implement them using Argus's existing infrastructure.

Argus must retain its identity, architecture and existing capabilities.

### Core operating lifecycle

**Reason → Plan → Authorise → Execute → Observe → Adapt → Verify → Capture Evidence → Persist Knowledge → Report**

Every stage must have clear responsibilities, test coverage and failure-handling behaviour. The AI must never be allowed to override deterministic security controls.

## 2. Phase 0 — Architecture discovery and implementation mapping

Before writing code, conduct a comprehensive audit of the current Argus repository.

### Inspect the existing architecture

- Main orchestration engine
- Agent and worker architecture
- Tool registry and execution routing
- AEE execution boundary
- Scope validation and authorisation
- Engagement intelligence
- Evidence verification contracts
- Memory and persistence infrastructure
- Reconnaissance and vulnerability discovery
- CLI and TUI interfaces
- Reporting and artifact management
- Testing infrastructure
- Model/provider abstraction
- CI workflows and branch protection

### Create the implementation matrix

For every proposed capability from S3–S12, classify it as already implemented, partially implemented, missing, implemented but insufficiently tested, or implemented but requiring architectural improvements.

Identify the exact files, classes, services and interfaces involved. Do not create a new service simply because a source recommends one.

### Deliverable and gate

Create `docs/architecture/source-integration-roadmap.md` containing the source reference, extracted principle, existing implementation, gap, proposed implementation, dependencies, security implications, tests and acceptance criteria.

Do not begin implementation until the audit and dependency map are complete.

## Phase 1 — Testing and reliability infrastructure

**Reference:** S3

**Objective:** Make Argus easier to test, maintain and improve without destabilising existing functionality.

### Implementation requirements

- Introduce or improve class-level testing.
- Introduce service-level testing.
- Separate unit, integration, subsystem and end-to-end tests.
- Ensure critical security controls have dedicated regression tests.
- Add deterministic tests for failure and recovery scenarios.
- Test model-independent behaviour without requiring live LLM calls.
- Ensure mocks cannot accidentally bypass security boundaries.
- Improve test execution speed without reducing coverage.
- Add tests for concurrency, state persistence and recovery.
- Ensure unclassified tests cannot silently disappear from CI.

### Acceptance criteria

Every critical service has identifiable test coverage; security invariants have regression tests; test groups have documented ownership; test reorganisation does not silently reduce execution; existing functionality remains intact; CI accurately reports failures.

## Phase 2 — Threat intelligence and detection vocabulary

**Reference:** S4 — ThreatDefence

**Objective:** Improve Argus's understanding and classification of security threats.

### Implementation requirements

- Introduce a structured threat vocabulary.
- Map relevant detection categories to MITRE ATT&CK.
- Introduce reusable detection rules.
- Build a threat footprint reporting capability.
- Associate observations with relevant threat categories.
- Preserve the distinction between observed behaviour and inferred threats.
- Allow detection rules to be updated independently of the LLM.
- Track rule versions and provenance.
- Ensure detections can be reproduced and independently verified.

### Acceptance criteria

Argus produces structured threat observations with relevant classifications, supporting evidence and confidence information.

## Phase 3 — Evidence-gated memory and knowledge management

**Reference:** S5 — LoupeFactory

**Objective:** Turn Argus memory into a reliable knowledge system rather than a collection of previous AI conversations.

### Implementation requirements

- Memory entries must have unique identifiers, evidence references, source/provenance, timestamps, last-verification timestamps, confidence or verification status, applicable scope/target associations, and expiration or invalidation conditions.
- Implement memory death conditions: evidence expiry, target configuration changes, disproved observations, failed verification, superseding evidence, or closed engagement context becoming invalid.
- Track meaningful workflow steps: attempted, succeeded, failed, unverified and avoid-repeat operations. Do not count meaningless model calls as progress.
- Introduce cold-reader verification: a separate reader inspects stored evidence without relying on the original AI's reasoning.
- Keep deterministic memory operations outside the LLM. The model may propose knowledge to store, but application logic validates and persists it.

### Acceptance criteria

Unsupported AI claims cannot become verified memory; expired information is not silently current; memory can be independently inspected; cleanup is safe and auditable; knowledge survives restarts; migrations remain backward-compatible.

## Phase 4 — Unified Argus command surface

**Reference:** S6 — Claude-BugHunter

**Objective:** Create a consistent command interface for Argus's security assessment capabilities.

### Implementation requirements

- Consolidate `scope` (inspect and validate authorised scope).
- Consolidate `surface` (discover the available attack surface).
- Consolidate `recon` (perform reconnaissance).
- Consolidate `hunt` (search for potential vulnerabilities).
- Consolidate `chain` (analyse relationships between findings).
- Consolidate `diff` (compare assessment results).
- Consolidate `validate` (verify suspected vulnerabilities).
- Consolidate `triage` (prioritise findings).
- Consolidate `remember` (store verified knowledge).
- Consolidate `memory-gc` (clean up expired or invalid memory).
- Commands must use existing services, expose structured results, support cancellation for long operations, provide progress, respect authorisation, and use consistent errors and exit codes.

### Acceptance criteria

Every command has documented arguments, predictable output, appropriate authorisation and automated tests.

## Phase 5 — Harness performance and model evaluation

**Reference:** S7 — Harness/orchestration

**Objective:** Make Argus measurable and enable evidence-based improvements to orchestration and model selection.

### Implementation requirements

- Track findings per assessment pass and per attack surface.
- Track verified findings per pass.
- Track tokens consumed per finding and per verified finding.
- Track tool success/failure rates, validation success rate and duplicate finding rate.
- Track time to first verified finding and total assessment duration.
- Track model/provider performance.
- Compare models across assessment stages and surfaces; do not assume one model performs equally across reconnaissance, planning, analysis and validation.
- Investigate the EVMBench evaluation gap, document missing benchmark coverage and develop a reproducible evaluation methodology.
- Produce structured comparisons across models, providers, runs, surfaces, workflow stages and tool categories.

### Acceptance criteria

Performance reports use actual assessment results, reproducible experiments and verified findings rather than model-generated claims. Do not invent benchmark results or claim compatibility without testing.

## Phase 6 — Engagement rules and execution safety

**Reference:** S8 — Intigriti

**Objective:** Make programme rules and engagement restrictions enforceable throughout the execution lifecycle. This is a foundational security requirement.

### Implementation requirements

- Represent engagement policy as structured data: authorised/excluded targets, permitted/prohibited methods, rate limits, testing windows, authentication conditions, data-handling restrictions and evidence-retention requirements.
- Enforce scope at the appropriate network boundary, not only during planning.
- Validate destination host, IP resolution, redirect destinations, ports, protocols, request methods and applicable engagement restrictions.
- Prevent DNS resolution and redirect behaviour from creating scope bypasses.
- Log authorisation decisions, tool invocations, execution results, target information, policy decisions, failures, approvals and cleanup events.
- Avoid unnecessarily logging credentials, authentication tokens or sensitive request data.
- Run controlled-environment pre-flight checks for execution backend, scope, permissions, network restrictions, tools, resource limits, evidence storage and cleanup capability.
- If critical pre-flight checks fail, execution must not proceed.

### Acceptance criteria

No agent-generated plan, tool call or model response can bypass deterministic engagement policy.

## Phase 7 — Context isolation and assessment lifecycle

**Reference:** S9 — mdp_sec

**Objective:** Improve context management, reduce unnecessary information and ensure assessment sessions close correctly.

### Implementation requirements

- Give each phase only relevant context: reconnaissance gets scope/discovery context; analysis gets relevant observations; validation gets the suspected finding and supporting evidence; reporting gets verified results and artifacts.
- Introduce one read-only pre-gate pass to inspect scope, review evidence, identify prior findings and duplicate work, determine whether further testing is authorised, and propose a plan. It must not perform active testing.
- Before new operations, check whether equivalent work has already been completed using target, endpoint, method, evidence and finding identity where appropriate.
- Treat closeout as teardown: stop workers, cancel outstanding operations, close browser sessions, terminate execution workspaces, release temporary resources, persist required artifacts, finalise engagement state and record cleanup results.
- Make cleanup failure visible and recoverable.

### Acceptance criteria

Assessment stages receive only necessary context, repeated work is reduced, and closing an engagement reliably releases temporary resources.

## Phase 8 — Agent tool discovery and documentation

**Reference:** S10 — 28-tool stack

**Objective:** Make Argus's tool ecosystem easier for agents to discover and use correctly.

### Implementation requirements

- Audit the existing tool registry.
- Introduce structured tool descriptions.
- Add a `Heads-up` field for important operational warnings.
- Document tool permissions, execution requirements, inputs, outputs, side effects and risk classifications.
- Generate an `llms.txt`-style agent discovery document.
- Keep documentation synchronised with the actual tool registry.
- Ensure unavailable or unauthorised tools cannot be presented as executable.
- Use warnings such as: requires explicit authorisation, read-only, may generate network traffic, requires authentication, produces unverified observations, or requires human approval.

### Acceptance criteria

The agent can discover available tools, understand limitations and select appropriately without undocumented assumptions. Do not turn a curated tool list into an assumed automated pipeline.

## Phase 9 — Security coverage and vulnerability gap analysis

**Reference:** S11 — Jok3rDb

**Objective:** Identify what Argus can and cannot detect, and measure its actual security assessment coverage.

### Implementation requirements

- Extract and document the six-gap taxonomy from the original source; do not invent categories.
- Map each gap against Argus's existing capabilities.
- Create a coverage matrix for supported, partially supported and unsupported vulnerability categories, available tools, validation requirements and evidence requirements.
- Use controlled, authorised environments for CVE-based validation scenarios.
- Track discovery, identification, reproduction, validation, evidence capture and reporting.
- Where applicable, use authorised and documented bug bounty outcomes to assess real-world usefulness.
- Do not treat an unsubmitted or unaccepted finding as a paid bounty result.
- Provide researchers with evidence, explanations and reproducible results; do not claim the harness replaces human judgement.

### Acceptance criteria

Argus has a documented and testable understanding of its security coverage and limitations.

## Phase 10 — Verification-driven orchestration architecture

**Reference:** S12 — Cloudflare

**Objective:** Integrate VDH/VVS workflow principles into Argus's orchestration and evidence systems. First inspect the original source and establish the exact meaning of VDH and VVS; do not invent expansions.

### Implementation requirements

- Map the source workflow against Argus's existing lifecycle: Reason → Plan → Authorise → Execute → Observe → Adapt → Verify → Capture Evidence → Report.
- Implement two-layer deduplication: observation deduplication across tools/workers/passes, and finding deduplication for the same underlying vulnerability. Preserve distinct evidence; do not merge on title or description alone.
- Implement a failure-to-pass verification gate: record initial failure, identified issue, corrective action, re-execution, new evidence and final status. A claim that a fix worked is not enough; independently observe the new result.
- Persist important state before launching parallel work: assessment state, execution records, worker assignments, evidence references, finding identities and recovery checkpoints.
- Implement a 25% context reserve based on the source recommendation, adapting to each provider's context-window limits. Reserve capacity for observations, errors, replanning, tool results, verification and reporting.
- Keep orchestration model-independent while selecting models per stage using measured performance. Model independence does not mean model quality is irrelevant.

### Acceptance criteria

Argus can recover from interrupted operations, deduplicate intelligently, independently verify fixes and preserve important state before parallel execution.

## Phase 11 — Integration, hardening and final validation

### Architectural review

- There is one authoritative execution boundary.
- There is one authoritative scope enforcement mechanism.
- Memory does not bypass evidence requirements.
- Tool discovery reflects actual registered tools.
- Orchestration does not bypass authorisation.
- Parallel workers share consistent state.
- Evidence survives restarts.
- Reporting distinguishes verified and unverified results.
- Cleanup works across normal and exceptional execution paths.

### Security testing

- Explicit empty scope and malformed targets.
- Redirect-based and DNS-related scope bypass.
- Unauthorised tool execution and approval bypass attempts.
- Expired engagement policies and invalid memory entries.
- Duplicate observations and conflicting worker results.
- Interrupted execution and failed cleanup.
- Concurrent state updates and recovery after process termination.

### Performance testing

- Memory overhead.
- Context consumption.
- Tool execution latency.
- Parallel worker performance.
- Persistence overhead.
- Recovery time.
- Assessment completion time.

### Documentation

Update architecture documentation, CLI documentation, tool documentation, security policy documentation, memory architecture, testing instructions, configuration reference and developer onboarding.

### Final release criteria

- All implementation phases reviewed.
- Relevant unit tests pass.
- Integration tests pass.
- Security regression tests pass.
- Linting and type checks pass.
- CI is green.
- Database migrations are verified.
- Existing Argus functionality remains intact.
- Documentation reflects the actual implementation.
- No unresolved critical security regressions remain.

## Implementation management rules

### Git workflow

- Inspect the current Git state.
- Identify existing open branches and pull requests.
- Do not overwrite or interfere with unrelated ongoing work.
- Create a dedicated feature branch for each implementation phase.
- Keep commits logically separated.
- Push completed work and open a pull request against `master`.
- Run CI and review changes.
- Merge only after required checks pass.
- Verify post-merge CI before starting dependent work.
- Do not merge directly into master.

### Implementation discipline

- Inspect before implementing.
- Reuse existing interfaces.
- Avoid unnecessary dependencies and architectural rewrites.
- Maintain backward compatibility where practical.
- Use deterministic logic for security-critical decisions.
- Never allow an LLM to authorise its own actions.
- Never treat generated claims as verified findings.
- Do not weaken existing security controls to make tests pass.

### Phase independence

Each phase must have a clearly defined objective, explicit dependencies, bounded scope, dedicated tests, documentation, a reviewable pull request and measurable completion conditions. If a dependency or architectural problem is discovered, resolve it before building additional functionality on top of it.

### Source fidelity

The supplied sources are references, not implementation specifications. Inspect original material before implementing source-specific concepts. Do not reproduce unlicensed code, proprietary datasets, unverified performance claims or unsupported research conclusions. Extract engineering principles and implement original Argus-compatible solutions.

## Expected final deliverables

1. A comprehensive testing and reliability system.
2. Structured threat intelligence and detection reporting.
3. Evidence-gated persistent memory.
4. A unified security assessment command surface.
5. Model and orchestration performance analytics.
6. Enforced engagement policies and execution safety.
7. Isolated assessment contexts and reliable teardown.
8. Structured tool discovery and agent documentation.
9. Security coverage and vulnerability gap analysis.
10. Verification-driven orchestration with deduplication and recovery.
11. Comprehensive integration tests and security regression coverage.
12. Updated architecture and developer documentation.

## Final instruction to the implementation agent

Treat this as a multi-phase engineering programme, not a single large coding task.

Start with Phase 0. Inspect the actual current state of Argus, including master, open pull requests, recent merges, migrations and existing implementations.

Do not assume that a feature is missing just because a reference source recommends it. Produce the architecture gap report and implementation dependency map first.

Then propose the safest implementation order, identifying which phases can run independently and which must be sequential. After presenting that plan, begin implementation phase by phase.

1. Create the appropriate feature branch.
2. Implement the functionality.
3. Write regression and integration tests.
4. Run the relevant test suites.
5. Run linting and type checks.
6. Review the security implications.
7. Commit and push.
8. Open a pull request against master.
9. Resolve review findings.
10. Merge only when all required checks pass.
11. Verify post-merge CI.
12. Move to the next dependent phase.

If CI fails, investigate the actual cause. Never hide failures, weaken tests or mark incomplete work as finished.

Maintain a running implementation tracker in `docs/architecture/source-integration-roadmap.md`.

For each phase, report: phase, implemented capabilities, files and services changed, tests executed and results, commit SHA, pull request, CI status and remaining issues.

**ULTIMATE OBJECTIVE**

**The objective is not to make Argus bigger. It is to make Argus more reliable, more autonomous, safer, more intelligent and demonstrably better at finding and verifying real security vulnerabilities.**

## Appendix — Source-to-capability map

| **Source** | **Principle to adapt** | **Argus area** |
|---|---|---|
| S3 — Testing | Per-class and per-service testing | Reliability and CI |
| S4 — ThreatDefence | Detection vocabulary and footprint reporting | Threat intelligence |
| S5 — LoupeFactory | Evidence-gated memory, death conditions, cold readers | Memory and knowledge |
| S6 — Claude-BugHunter | Unified command surface | CLI and workflow entry points |
| S7 — Harness/orchestration | Findings/token metrics per surface and model | Evaluation and orchestration |
| S8 — Intigriti | Programme rules as enforced envelope; proxy scope; logging; pre-flight | Execution safety |
| S9 — mdp_sec | Isolated context, read-only pre-gate, closeout teardown | Lifecycle management |
| S10 — 28-tool stack | Heads-up field and agent discovery document | Tool registry |
| S11 — Jok3rDb | Six-gap taxonomy and proof by CVE/bounty | Coverage and validation |
| S12 — Cloudflare | VDH/VVS, dedup, fix gate, persistence, context reserve | Verification and orchestration |
