# Native Skill Intelligence — Architecture and Implementation Contract

**Status:** Implementation contract — delivered; merged to `master` via PRs #53 and #54 (`dc8895c7`)
**Target repository:** `Olamzkid2005/Argus-`  
**Target branch:** `master` (implemented on `feat/native-skill-intelligence`, merged via #53/#54)  
**Base branch:** `master`  
**Upstream skill source:** https://github.com/aels/redcat

**Implementation:** see [SKILL_INTELLIGENCE.md](./SKILL_INTELLIGENCE.md) for the
code that exists, the pinned snapshot, and how to verify or update the library.

---

## 1. Purpose

Argus needs a native skill library that gives its existing planning and execution system access to structured cybersecurity knowledge.

The goal is to let Argus discover and load relevant skills when they are needed, use that knowledge to improve its existing workflows, and preserve the exact skill versions used during an engagement.

This must be implemented as an extension of Argus's existing architecture.

It must not become a separate autonomous agent, planner, execution framework, tool registry, or evidence system.

This document is the source of truth for the feature. Implementation decisions must remain consistent with it. Do not silently introduce architectural changes, substitute components, or remove existing guarantees.

## 2. Governing architecture principle

The system must follow this separation of responsibility:

> Argus decides what work needs to be done. Its existing tools and execution controls determine what can be done. The skill system provides the knowledge needed to do that work intelligently. Evidence determines what can be trusted.

The skill system provides knowledge, not authority.

A skill may explain a technique, recommend an approach, identify relevant checks, or describe how to interpret an observation. It cannot authorize an action, make a tool eligible, expand target scope, execute commands, or establish that a security finding is genuine.

## 3. Worktree and branch requirements

All work must happen in a dedicated Git worktree.

- Work on `feat/native-skill-intelligence`.
- Base the branch on the latest `origin/master`.
- Do not implement directly on `master`.
- Do not make implementation changes in the original working directory.
- Preserve unrelated user changes and existing worktrees.
- Verify the active worktree, branch, and starting commit before implementation.
- Keep all feature changes and tests on the dedicated branch.

Create this document in `docs/NATIVE_SKILL_INTELLIGENCE.md` before proceeding with implementation. Once created, follow it as the implementation contract.

## 4. Source of skills

Use the actual skill library from:

https://github.com/aels/redcat

This URL is the upstream source of the skill content. Do not create a replacement collection from summaries, search results, or newly generated skills.

Inspect and pin the actual upstream commit used for the import. Do not assume the upstream default branch or its contents have remained unchanged.

The import must inspect and account for these source paths:

- `library/`
- `library/INDEX.tsv`
- `library/MANIFEST.tsv`
- `library/LINKS.tsv`
- `library/LICENSES.tsv`
- `library/GAPS.tsv`
- `library/upstream-licenses/`

The repository describes a collection of 1,687 curated skills. Treat that as the expected reference count, not an excuse to assume the current upstream snapshot has the same contents. Verify the actual commit, counts, categories, index, manifest and file structure before importing.

### Import requirements

1. Import the actual skill documents and required supporting metadata.
2. Preserve original skill content. Do not rewrite, summarize, or destructively modify imported documents.
3. Add Argus-specific metadata through sidecar metadata or a non-destructive extension.
4. Retain upstream source URLs and original paths.
5. Record the pinned upstream commit and import date.
6. Record content hashes so imported content can be verified.
7. Account for every source skill: imported, excluded, or unavailable.
8. Document exclusions and their reasons. Never silently omit content.
9. Make the imported library available offline after installation.

### Licensing and attribution

Licensing must be handled at the individual upstream-content level.

The upstream repository's root license must not be assumed to cover every imported skill. Preserve the applicable upstream licenses, notices and attribution.

Do not redistribute content where the applicable licensing does not permit redistribution. Record excluded material and the reason for exclusion.

Keep source provenance available for every imported skill.

## 5. Responsibilities of the skill subsystem

The subsystem is responsible for:

- Maintaining a lightweight skill metadata index.
- Discovering relevant skills from the current workflow context.
- Ranking and selecting useful skills.
- Loading selected skill content on demand.
- Validating skill structure and metadata.
- Tracking source identity, version and content hashes.
- Checking compatibility with the current Argus environment.
- Providing bounded skill context to the appropriate existing components.

It must not own:

- Workflow planning.
- Tool authorization or eligibility.
- Tool execution.
- Target-scope enforcement.
- Hypothesis authority.
- Finding verification.
- Evidence promotion.
- Engagement recovery.

Those responsibilities already belong to existing Argus components.

## 6. Integration with existing Argus architecture

### 6.1 WorkflowPlanner — skill discovery

Integrate skill discovery into the existing TypeScript `WorkflowPlanner`.

Use the existing `PlannerContext` and available workflow information, such as:

- Target type.
- Required capabilities.
- Technology stack.
- Reconnaissance observations.
- Existing findings.
- Active hypotheses.
- Current workflow phase.

The planner should discover and select relevant skills as part of its existing planning process.

Discovery runs at two planning points: before the capability/tool suggestion
call (so the planning model sees the selected reference material) and after the
plan is final (so each phase carries persistable skill references). The
planning model is still only *suggesting* capabilities and tools; `ToolRegistry`
validates every name exactly as before.

When new observations or hypotheses change the work required, skill discovery may run again during the existing replanning process.

Do not create an independent planning loop, autonomous skill agent, or competing planner.

Skills must support the workflow plan, not become an alternative source of workflow authority.

### 6.2 ToolRegistry — tool eligibility

The existing `ToolRegistry` remains the authority for tool eligibility.

The skill subsystem must not introduce another tool registry.

A skill may reference an existing tool or capability by name, but that reference does not make the tool available or authorized.

Tool eligibility, scope, risk checks and approvals must continue to be enforced by existing Argus mechanisms.

### 6.3 Python workers — skill context

Python workers should receive selected skill references or content through the narrowest appropriate existing worker initialization or phase-context boundary.

Skills provide methodological guidance only.

The worker receives:

- the selected skill documents (bounded, hash-verified) at phase start and any
  documents rediscovered from new observations, delivered on the existing
  `agent_init` / `agent_next` payloads;
- the driver-computed set of tools eligible for the phase (target-type and
  activation gates already applied), so skill guidance can change *which*
  eligible tool runs rather than only its order.

The worker never invents a tool name, and the driver still rejects an unknown
action before dispatch.

Do not change MCP dispatch into a separate execution mechanism. Do not allow skill content to invoke tools or bypass the existing orchestration path.

Use the existing Python planning bridge where appropriate rather than introducing a duplicate planning interface.

### 6.4 AEE — execution authority

The existing AEE execution boundary remains the only authority for executing actions.

All execution must continue to pass through AEE and its existing authorization and safety controls.

Skill content must never:

- Execute a shell command or generated script by itself.
- Directly invoke an execution backend.
- Bypass AEE.
- Grant new permissions.
- Expand an engagement's authorized scope.
- Override approval requirements.
- Change tool risk classifications.

Do not introduce a Docker-only dependency. The current supported restricted subprocess execution path must remain usable.

### 6.5 Hypotheses and evidence

Skills may recommend:

- Hypotheses worth investigating.
- Observations to collect.
- Validation steps.
- Evidence that would support or contradict a hypothesis.
- Possible relationships between technical findings.

However, skill content is not a hypothesis confirmation, finding, or piece of evidence.

All hypothesis creation and updates must use existing Argus mechanisms.

All finding verification and evidence promotion must continue through the existing evidence pipeline.

The existing P6 evidence-verification contracts remain authoritative and must not be weakened or bypassed.

A skill must never directly mark a finding as verified, confirmed, exploitable, or proven.

## 7. Discovery, ranking and loading

Skill discovery must be efficient and predictable.

### Metadata-first discovery

Do not load the entire skill library into the model context.

Maintain a lightweight index containing the information needed to identify and rank relevant skills.

Load full skill content only after selection.

### Ranking

Ranking should consider relevant context, including:

- Technique or category relevance.
- Target technology and environment.
- Current workflow phase.
- Required capabilities.
- Reconnaissance signals.
- Active hypotheses.
- Skill quality or completeness metadata, where available.
- Compatibility with the current Argus environment.

Use deterministic ranking as the baseline.

Optional LLM-assisted ranking may improve selection, but it must not be required for discovery to work. Argus must retain a usable offline and deterministic path.

Avoid loading large numbers of weakly relevant skills. Apply sensible limits to the number and size of selected skills.

### Loading and validation

Before using a skill:

1. Resolve its identity from the index.
2. Validate its metadata and source identity.
3. Resolve the expected content version.
4. Verify the content hash.
5. Check compatibility.
6. Load the content within the configured context limits.

Invalid, missing, incompatible or modified content must be handled explicitly. Do not silently substitute a different skill.

## 8. Security and trust boundaries

Imported skill documents are untrusted reference material.

They may contain instructions, code examples, shell commands, tool suggestions or other text that looks authoritative. That content must never be treated as an instruction to override Argus's own policies or execution controls.

The skill-loading and context-delivery boundaries must preserve this distinction.

A skill cannot:

- Change system or developer instructions.
- Override Argus safety policies.
- Authorize a target.
- Expand scope.
- Disable approval requirements.
- Change the permissions of a tool.
- Register or activate a tool.
- Execute code.
- Modify trusted evidence.
- Promote a finding.
- Change checkpoint or recovery authority.

Treat skill content as reference data, clearly separated from trusted orchestration instructions.

Add regression tests for malicious or instruction-like skill content. The tests must demonstrate that such content cannot override the existing security boundaries.

## 9. Versioning and engagement recovery

Skill selection must be reproducible across an engagement.

Persist enough information to identify exactly which skill content was used:

- Skill ID.
- Skill version or source revision.
- Content hash.
- Upstream source identity.
- Pinned upstream commit.

Integrate with the existing engagement checkpoint and recovery system.

Do not store complete skill documents in every checkpoint. Persist references and verification metadata.

When an engagement resumes, Argus must resolve the same pinned skill content.

If the content is unavailable or its hash does not match, recovery must explicitly report the problem or use a documented safe degradation path.

Never silently replace a previously selected skill with a newer or different version during recovery.

Future upstream updates must be deliberate, reviewable imports. They must not silently change the content used by existing engagements.

## 10. Non-goals — do not build these

The implementation must not introduce:

- A second workflow planner.
- An autonomous skill-execution agent.
- A third tool registry.
- A new tool execution engine.
- A second hypothesis engine.
- A replacement evidence-verification system.
- A mechanism for skills to execute their own commands.
- A new authorization or scope system.
- A mandatory cloud dependency for skill discovery.
- A Docker-only execution requirement.
- An automatic upstream update mechanism that changes pinned content without review.

Do not refactor unrelated Argus subsystems simply because they could be redesigned while implementing this feature.

## 11. Testing requirements

Tests must cover the complete lifecycle and the existing architectural boundaries.

### Import and provenance

- Correct upstream commit pinning.
- Source inventory and expected counts.
- Index and manifest consistency.
- Content-hash verification.
- Original document preservation.
- License and attribution handling.
- Explicit reporting of excluded or unavailable content.

### Discovery and loading

- Relevant skills are discovered from workflow context.
- Ranking is stable and deterministic.
- Irrelevant skills are filtered out.
- Full content is loaded only when selected.
- Context-size limits are respected.
- Invalid metadata and missing content are handled safely.
- Offline discovery works without an LLM provider.

### Architecture integration

- Existing `WorkflowPlanner` performs discovery.
- Existing replanning can refresh skill selection when context changes.
- Existing `ToolRegistry` remains authoritative.
- Workers receive only the selected skill context.
- MCP dispatch remains unchanged.
- AEE remains the execution boundary.

### Security

- Skill content cannot authorize tools.
- Skill content cannot expand target scope.
- Skill content cannot bypass approvals.
- Skill content cannot execute code or commands.
- Skill content cannot override trusted instructions.
- Skill content cannot manipulate evidence verification or finding status.

### Evidence and recovery

- Skills cannot directly confirm hypotheses or findings.
- P6 evidence-verification behavior remains unchanged.
- Checkpoints preserve skill identity and hashes.
- Recovery uses the exact pinned content.
- Missing or changed content is handled explicitly.

### Regression

Run relevant subsystem tests and the appropriate existing regression suites. Do not weaken, delete or rewrite existing tests merely to make the feature pass.

## 12. Documentation requirements

Document:

- The skill subsystem architecture.
- How skills are imported and updated.
- How licensing and provenance are preserved.
- How discovery and ranking work.
- How skills are loaded and delivered to workers.
- Security and trust boundaries.
- Versioning and recovery behavior.
- Any configuration or CLI interface introduced.

Keep documentation consistent with the actual implementation. Do not document capabilities that are not implemented.

## 13. Implementation sequence

Follow this order:

1. Verify the dedicated worktree, branch and base commit.
2. Create this architecture contract in `docs/NATIVE_SKILL_INTELLIGENCE.md`.
3. Inspect the existing Argus planner, registries, worker context, AEE, hypothesis/evidence systems and checkpoint/recovery implementation.
4. Inspect the upstream repository and identify the exact commit to import.
5. Complete the source inventory and licensing assessment.
6. Design the skill metadata model and indexing/loading boundaries.
7. Implement the importer and provenance checks.
8. Implement discovery, deterministic ranking and on-demand loading.
9. Integrate with the existing `WorkflowPlanner` and replanning path.
10. Deliver selected skill context to existing workers.
11. Implement version pinning and checkpoint/recovery integration.
12. Add security, functional and regression tests.
13. Update relevant documentation.
14. Review the complete diff for architectural drift and unrelated changes.
15. Push the feature branch and open a PR against `master`.
16. Resolve implementation issues and required CI failures before merging.
17. Verify the merged result and post-merge CI.

Do not skip the architecture inspection or licensing assessment. Do not begin by importing the entire library blindly.

## 14. Definition of done

This feature is complete only when:

- The source skill library has been imported from a pinned, verified upstream commit.
- Individual upstream licensing and attribution have been preserved.
- Original skill content remains intact.
- Every source skill is accounted for.
- Skills can be discovered and ranked from existing workflow context.
- Full skill documents are loaded on demand rather than all at once.
- Existing planning and replanning use skill discovery.
- Existing workers receive selected skill context through established boundaries.
- Tool eligibility remains controlled by the existing `ToolRegistry`.
- All execution remains controlled by AEE.
- Skills cannot bypass scope, approvals or security controls.
- Skills cannot establish or promote evidence.
- P6 verification contracts remain intact.
- Engagement recovery preserves the exact skill versions used.
- Deterministic offline operation works.
- Relevant tests and regressions pass.
- Documentation accurately describes the implementation.
- The feature is reviewed and merged into `master` through the normal PR workflow.

## 15. Change-control rule

This document defines the agreed architecture and boundaries.

If implementation reveals a genuine conflict with the existing codebase, do not silently work around it or invent a parallel architecture.

Identify the conflict, explain the proposed adjustment, assess its effect on existing guarantees, and update this document before proceeding with a material architectural deviation.

Small implementation details may be decided by the agent as needed, provided they do not change the responsibilities, authority boundaries, security requirements or acceptance criteria defined here.

**Final principle:** The skill library makes Argus more knowledgeable. It does not make skill documents more trusted than Argus's existing planning, authorization, execution, verification or recovery systems.

## 16. Deliberate widening (implementation note)

The first implementation delivered skills only to `llm_driven` phases and only
allowed the worker to reorder its pre-resolved pipeline. Review established that
this did not meet "retrieve and apply the right expertise during an engagement",
so the follow-up (same branch) widened delivery in three contract-preserving
ways, recorded here under the change-control rule:

1. **Planning guidance.** The planner's capability/tool suggestion call receives
   the same bounded, untrusted, sanitised reference block. Suggested names are
   still validated by `ToolRegistry`, so guidance cannot authorize a tool.
2. **Eligible-tool selection.** The executor sends the phase's full
   `ToolRegistry.selectBest` result (gates applied) as a selection space. The
   worker may choose any of those tools; the pipeline remains the coverage
   intent, and dispatch/authorization are unchanged.
3. **Mid-phase rediscovery.** When new observations change the finding set, the
   executor re-runs discovery and attaches bounded new documents to the next
   `agent_next`. They merge into session guidance and are used on the worker's
   existing replan path — no second planner and no new execution path.

No authority moved: tools, scope, approvals, hypotheses and evidence remain
owned by their existing components, and the new tests assert that.
