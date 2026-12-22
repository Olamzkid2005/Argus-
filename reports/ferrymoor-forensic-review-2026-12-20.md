# Ferrymoor forensic review — logs and timeline

Date: 2026-12-20. Scope: all available Ferrymoor Partners (ctfbox.net) logs and persisted records.
All times are UTC. Local time is UTC+1.

## 1. Sources inspected

| Source | What it holds |
|---|---|
| `~/.local/share/opencode/opencode-local.db` (tables `session`, `part`) | Full TUI chat history: prompts, reasoning, tool calls, tool outputs, errors, tokens, cost, timestamps |
| `~/.argus/assessments/assessments.db` | `engagements`, `findings`, `hypotheses`, `spec_experiences`, `agent_continuity_events`, `agent_decision_log`, `agent_observation_index` |
| `~/.argus/argus.db` | Assessment workflows (`ENG-mxvfnc08-2l`), phases, tool log |
| `~/.argus/evidence/31efbcfe-.../` | Two verification/knowledge artifacts (run 6) |
| `live-testing/run-05-...`, `live-testing/run-06-...`, `live-testing/README.md` | Operator-written run notes |
| `~/.argus/run-engagement.json` | Last target/engagement marker (`9e00bc71`, target `4d97...`) |
| `.env`, `~/.argus/config.yaml`, `~/.config/opencode/opencode.jsonc`, `~/.config/opencode/agent/authority-coordinator.md` | Effective configuration |

No process was running at review time. There is no single five-hour run in the logs. There were **three Ferrymoor runs plus one crashed automated assessment**, spread over 2026-12-19 21:17 UTC to 2026-12-20 15:36 UTC. Total active time is about 2 h 55 min.

## 2. The four Ferrymoor attempts

| # | Session / id | Window (UTC) | Target | Engagement | Duration | End state |
|---|---|---|---|---|---|---|
| Crashed | `ENG-mxvfnc08-2l` + session `ses_d6dfa91a` | Dec 20 05:56:01 → 06:03:40 | `2a95f3cbd6be804ca757` | `ENG-mxvfnc08-2l` | 7.7 min | FAILED in TUI with JS error; 0 phases, 0 findings, 0 tool log rows |
| Run 5 | `ses_d6fd5398bffey3P7CycRzxCdNa` | Dec 19 21:17:32 → 22:36:40 | `bf21b7e4226188b50f4a` | `77a2085e-...` | 78.8 min | Time-boxed by operator; 0/4 flags; 6 SPEC diagnostics written (one is a false negative) |
| Run 6 | `ses_d6ded87e1ffeIQvvplSAy7QjNQ` + `ses_d6dde3bcfffeNhlU51KmlXpP21` | Dec 20 06:10:13 → 07:14:47 | `2a95f3cbd6be804ca757` | `31efbcfe-...` | 64.5 min | 1 finding (FM-01 JWT key confusion) verified in real HTTP; 0/4 flags |
| Run 7 | `ses_d6c157e49ffe0eRoNPY9lf0Gv3` | Dec 20 14:45:49 → 15:36:31 | `4d9703c116a98cbf6f88` | `9e00bc71-...` | 50.7 min | Stops mid-investigation; nothing persisted except the engagement row; 0/4 flags |

## 3. Timeline

### 3.1 Run 5 — 2026-12-19 (target `bf21...`)

- **21:17:32** Operator: "there are 4 flags in this test lab find all of them". `argus-intelligence` returns `graph.asset_count: 0`, `finding_count: 0`, `hypothesis_count: 0`. `httpx`/`whatweb`/`katana` run once.
- **21:18:08–21:25:24** Coordinator maps the API with bash+python (71 bash calls total in the session). Creates a traveller, applies as partner (`PA-WH4P4R5X`), exchanges for an RS256 JWT, decodes it, probes JWT `alg:none` and HS256, token exchange tampering, signup mass assignment, commissions/statement/export, and `/api/v1/itineraries/<id>` (leaks seeded partner `PA-3RYPFXUC`). No skill loaded and no SPEC recall at any point in the run.
- **21:25:24** Operator: "you have subagents check all your tools they will help".
- **21:26:07** Recon subagent completes in 7 min (119 `webfetch` calls, 93 non-2xx). Report adds `/api/v1/itineraries/<id>`, the partner-id leak, and the v1 docs chain.
- **21:26:14 / 21:26:27 / 21:26:36** Three `task` calls (partner auth/JWT/statement, export/job queue, traveller API) return **error "Tool execution aborted"** to the coordinator.
- **21:26:44 → 22:18:03** Coordinator is idle for **52 minutes** (no tool calls).
  - The three subagent sessions are in fact still running until ~22:17: gen1 104 bash calls (19 errors), gen2 89 bash calls, trav 75 bash calls. None ever writes a final answer part (each session has only the prompt as text).
  - **22:06:32** In `gen2` (export/job-queue subagent), a test shows `HS256` signed with `pem.strip()` returns **200**. 22:07:01 reasoning: "Key confusion works!" 22:07:04 creates `forge.py`; 22:07:24 gets seeded partner session 200 + 5 commission statements. It then probes statement refs and finds no `list_ref`.
- **22:18:03** Operator: "30m left gather what we have now ...". Coordinator believes the subagents were aborted and says it will redo their work. It never sees gen2's discovery.
- **22:22:39** Coordinator re-tests HS256 variants. Its helper `probe()` defaults to `/api/partner/v2/profile`, which pins RS256 and returns 401 for every variant. **22:23:41** it concludes "HS256 confusion ruled out".
- **22:24:40** Operator: save learnings to SPEC, document time, add to live-testing.
- **22:27–22:28** Six SPEC diagnostics written as `attempted / unsuccessful`, including "RS256 partner JWT: alg=none, HS256 public-key confusion and kid/jku injection all rejected" (`c3f55214-...`). The false negative is now stored as knowledge.
- **22:28–22:36** `live-testing/run-05-ferrymoor-ctf-2026-12-19/` notes and evidence written. Notes also label HS256 "ruled out".
- Persisted for `77a2085e`: 6 SPEC diagnostics, 1 finding (`AI_SURFACE_NEGATIVE`, INFO, unverified), 0 hypotheses, 0 observation-index rows.

### 3.2 Crashed automated assessment — 2026-12-20 05:56–06:03

- `ENG-mxvfnc08-2l` created 05:56:01, status FAILED at 06:03:40. Session `ses_d6dfa91a` contains one error text:
  `(finding.evidence ?? []).reduce is not a function`.
- `~/.argus/argus.db` has no phases, findings or tool-execution rows for this engagement. This is the only `argus assess` workflow attempt on Ferrymoor, and it produced nothing.

### 3.3 Run 6 — 2026-12-20 06:10–07:14 (target `2a95...`, engagement `31efbcfe`)

**Run 6a (06:10:13–06:26:37, `ses_d6ded87e`)**
- Operator sends only the URL. `argus-intelligence` objective is auto-set to "Assess the target for security vulnerabilities (CTF challenge)" — **the four-flag objective is lost**.
- 06:10:20–06:11 `argus-intelligence`, `httpx`, `whatweb`, `webfetch`, `katana`, `nuclei` (one weak-cipher template hit). No HTTP bug hunting after that.
- 06:11:16 Operator: "check the argus skill library and spec recall too". Skill search works (618 skills; finds `exploit-dev/ctf-web`, `web-exploit/jwt-testing`). `argus spec stats/recall --engagement-id 31efbcfe...` **fails**:
  `Backend: postgres ... Error: invalid input syntax for type uuid: "local"` and `SPEC recall unavailable: invalid input syntax for type uuid: "local"`.
  Root cause: local tenant routes to postgres backend while the catalogue is in the SQLite local DB.
- 06:14–06:26 The agent stops assessing and fixes code: `argus-workers/spec/store.py`, `spec/service.py`, `cli/main.py`, plus new `tests/test_spec_tenant_routing.py`. 45 SPEC tests pass. Session ends with "Fixed the SPEC recall bug". This used 12 of 16 minutes.

**Run 6b (06:26:56–07:14:47, `ses_d6dde3bc`)**
- 06:27:01 `argus skill search`; 06:27:14 `argus skill show exploit-dev/ctf-web`; 06:27:56 recon subagent (2.2 min, 72 `webfetch`).
- 06:30:29–06:31:53 Creates partner `PA-S3GDUQM4`, obtains RS256 JWT, hits the redaction bug (inline `"Authorization"` literal in heredoc is rewritten to `__REDACTED__`; agent works around it).
- **06:32:27** "Confirmed RS256→HS256 key confusion": `pem.strip()` as HMAC secret, `sub=PA-3RYPFXUC` → `session` 200 (Nettlewharf Travel), `commissions` 200 with 5 statements. v2 rejects the same token with 401.
- 06:33–06:35 Probes `list_ref` in commissions and export; absent.
- 06:40:02 Operator: "continue when you're stuck load a different tool and methodology load spec again". Agent uses `arjun` (unauthenticated → 401 on all probes, so its "no params" result is unreliable), hits the 30/min partner rate limit, derives nothing new.
- 06:54:06 First `verification-agent` call with finding FM-01 returns `[]` (four blockers: `title` not mapped to `type`, label `confidence: "high"` rejected, HS256 oracle missing, plus the earlier evidence-shape crash).
- 06:55–07:01 Edits: `tools/run_agent_tool.py`, `tools/verification/reproduction_engine.py` (adds HS256 key-confusion oracle), `tools/verification/confidence_scorer.py`.
- **07:03–07:06** Re-run of `verification-agent` → **CONFIRMED, proof_status `reproduced`**, verification_result `23be7cd2-...`, contract `jwt-none-algorithm-http`, verifier `finding_verifier.jwt_none_algorithm`. Evidence attached under `~/.argus/evidence/31efbcfe-.../` (2 files).
- 07:07–07:08 Manual SPEC submission → verified experience `3dfd351c-...` (the first automatic learn path rejected it; async queue had to drain). Creates `~/.agents/skills/spec-save-recall/SKILL.md`.
- 07:11–07:14 Writes run-06 notes/evidence and README. Ends at 07:14:47 with "Done".
- Persisted for `31efbcfe`: 3 finding rows (KNOWN_VULNERABILITY HIGH, `jwt` HIGH, VERIFICATION_SUMMARY INFO) — **all show `status=UNVERIFIED, verified=0`** even though verification says CONFIRMED. No hypotheses, no observation index, no decision-log or continuity rows. Evidence files exist.

### 3.4 Run 7 — 2026-12-20 14:45–15:36 (target `4d97...`, engagement `9e00bc71`)

- 14:45:49 Operator: "find the 4 flags in this public lab". `argus-intelligence` → `graph.asset_count: 0`.
- 14:46:21 Recon subagent completes (2.2 min, 72 `webfetch`).
- **14:47:56** Operator: "check spec and skills". This is the first time skills/SPEC are consulted in any Ferrymoor run. 14:49:54 skill search + SPEC list; 14:50:27 finds prior history for this lab; 14:50:29–14:53:36 reads run-06 FM-01 evidence, SPEC diagnostics, `ctf-web` and JWT skills; also reads run-06 notes at 15:12.
- 14:54:29–14:57:27 Rebuilds the partner flow and forges the HS256 token (again hits the redaction bug at 14:55:26, works around it). 14:57:27 HS256 works.
- 14:57:49–15:36:19 **~39 minutes on the `list_ref` blocker**, no new hypothesis survives: commissions params (~22 params), projection headers, statement route variants, known IDs as `ref`, export type handling, token-exchange override (sub stays own partner), forged claim variants, webhook HMAC with many secret candidates (all 401), pagination, schema/docs endpoints, public writeup search, source/backup discovery. Rate limit 429s repeatedly; 15:03:29 operator: "you did not update the todo also".
- **15:32:22** Sending `%` as statement ref returns **Cloudflare 520** (origin exception). Encoded retries return 404.
- 15:36:19 Last action: threaded discovery for source/backup/config paths. Session ends with no closing message and no documentation.
- Persisted for `9e00bc71`: engagement row only. 0 findings, 0 hypotheses, 0 observations, 0 decision-log rows, 0 continuity events, no evidence directory.

## 4. The eight evidence questions

### A. Effective configuration
- All investigative work ran through the opencode TUI chat with agent `authority-coordinator`, not through the Argus assessment pipeline or Blitz/governor. `authority-coordinator.md` is a generic coordination prompt; the "skills first / fan out with subagents" rules live in the `build` agent prompt only.
- Only one ferrymoor attempt used the `argus assess` workflow (`ENG-mxvfnc08-2l`, 05:56) and it crashed after 7.7 min with zero persisted rows.
- Model for every session: `refuseless/deepseek-v4.1-flash-abliterated`, variant `low` (low reasoning). `.env` defaults (`LLM_MODEL`, `LLM_AGENT_MODEL`, `ARGUS_PLANNER_MODEL`) name `qwen4-35b-abliterated`; the TUI session model overrides them.
- Feature flags in `.env`: `ARGUS_FF_FINDING_VERIFICATION=1`, `ARGUS_FF_SPEC_SELF_LEARNING=1`, `ARGUS_GRAPH_EXPLORATION=on`, `ARGUS_ALLOW_UNSCOPED=1`. No aggressiveness or `require_swarm` variables are set. The graph returned 0 assets at the start of every run.
- Objective was inconsistent: runs 5 and 7 got "find 4 flags"; run 6 got "Assess the target for security vulnerabilities" because only the URL was sent. There is no CTF objective profile or flag tracker.

### B. Agent execution events
- **Run 5:** 4 subagents dispatched; 1 (recon) returned. 3 specialist subagents did 50 min of real work and found the key exploit (`gen2` proved HS256 key confusion at 22:06:32), but the `task` tool reported error and returned no output, so the coordinator never saw it and mislabelled the class as ruled out. Their work was then discarded when the operator took over.
- **Run 6:** 1 recon subagent in run 6b; all exploit work done by the coordinator through bash. 0 specialists in 6a (code-fix session).
- **Run 7:** 1 recon subagent; everything else 56 bash calls by the coordinator.
- No run used a specialist swarm. No per-agent objective, evidence contribution or duplication metric exists in the persisted data.

### C. LLM decision history
- One provider/model in all sessions; no provider error or failover parts. Costs: run 5 $0.36, run 6a $0.28, run 6b $0.54, run 7 $0.34. Context per response stayed modest (13k–47k input, cache read 9–19M total); no compaction event (`time_compacting` null).
- Decision failures that are visible:
  - Run 5: coordinator tested HS256 against the **v2** endpoint (`/api/partner/v2/profile`) and declared the class rejected; the subagent had proved it on v1.
  - Run 5/6/7: repeated redaction-induced syntax errors (`__REDACTED__` inside code) — 5 separate tool failures, and 19 bash errors in run-5 gen1.
  - Run 7: after proving HS256 in 3 min, spent 39 min on the same blocked `list_ref` hypothesis with parameter/route guessing; no strategy change after 15:10 except retrying.
  - Run 6a: 12 of 16 min spent fixing SPEC instead of testing the target.
- No decision-log rows exist for these engagements (`agent_decision_log` count for the three UUID engagements = 0), so model/provider per decision was not recorded.

### D. Tool execution history
- Coordinator mostly shells out: run 5 71 bash (native tools: argus-intelligence ×2, httpx, whatweb, katana, todowrite ×2, task ×4), run 6a 70 bash, run 6b 89 bash + arjun ×2 + verification-agent ×2 + VKE ×1 + 1 task, run 7 56 bash + 1 task + 1 intel.
- Failures observed: `task` "Tool execution aborted" (3×); redaction-mangled heredocs; 120 s command timeouts (4×); `edit` oldString mismatch (1×); `verification-agent` empty result on first call; SPEC postgres/sqlite routing; TUI `finding.evidence` crash.
- No result-to-coverage labels (`TESTED_AND_NEGATIVE`, `EXECUTION_FAILED`, `BLOCKED_BY_DEFENSE`, `VERIFIER_UNSUPPORTED`, `INCONCLUSIVE`) exist in these logs. `arjun`'s unauthenticated 401 sweep was nearly treated as a negative result until the agent noticed.

### E. HTTP response history
- Traffic reached the origin application. Responses are app JSON with Cloudflare headers (`cf-cache-status: DYNAMIC`, `server: cloudflare`). **No bot challenge or JS challenge page was seen** in any session. 401/403 responses are app JSON (`invalid_token`, `forbidden`, `unauthorized`), not edge blocks.
- App rate limit (30 partner calls/min) produced many 429s: gen2 11, trav 35, gen1 2, run 6b several, run 7 several. The three run-5 subagents plus coordinator shared one IP bucket, so they throttled each other.
- One edge error: `%` in statement path → **Cloudflare 520** at 15:32:22 (origin crash), retried encoded → 404.
- No response-provenance classification is recorded by the tools; the classification above is inferred from headers and body format.

### F. Hypothesis history
- `hypotheses` table: 0 rows for all three Ferrymoor engagements. Reconstructed from chat:
  - Probed and rejected: `alg=none`, RS256→HS256 (on v2 in run 5 main; **actually works on v1**), `kid`/`jku`, token-exchange parameter tampering, signup/apply mass assignment, commissions `partner` BOLA, export field injection without valid ref, webhook HMAC guesses, holiday `q` SQLi, stored XSS via agency name, v2 accepting HS256, wildcard `%` ref (caused 520).
  - Confirmed: public itinerary leaks seeded partner id `PA-3RYPFXUC`; v1 accepts HS256 signed with stripped public PEM (first proved 22:06:32 by a lost subagent; re-proved 06:32:27 and 14:57:27); 5 commission statements read as seeded partner.
  - Blocked: `list_ref` is never returned by `commissions`; without it the `statement` → `export` (`mark_review`) chain cannot start. All four flags remain unidentified.
- The run-5 SPEC diagnostic `c3f55214-...` records a false negative that contradicts the run-6 verified experience `3dfd351c-...`. Run 7 followed the correct experience only after the operator told it to check SPEC.

### G. Knowledge activation history
- Run 5: no skill load, no SPEC recall, no knowledge-engine call. Six diagnostics written post-hoc; one wrong.
- Run 6a: skill search worked (finds CTF/JWT/broken-access-control skills); SPEC recall failed (`invalid input syntax for type uuid: "local"`), fixed in code mid-run.
- Run 6b: `ctf-web` loaded at start; knowledge engine returned CVE-2015-9235 and CVE-2016-5431 but marked both `not_applicable` (synthetic product string). Verified finding saved to SPEC.
- Run 7: SPEC + skills loaded only after the operator prompt at 14:47:56; then it reused FM-01 and found the primitive in 3 min. No SPEC record or notes were saved afterwards.
- SPEC catalogue state for the three engagements: 6 diagnostics from run 5 (`attempted/unsuccessful`), 1 verified experience from run 6 (`3dfd351c-...`), nothing from run 7.

### H. Objective / flag history
- **Flags captured: 0 of 4 in every run.** The flag format and the four objectives were never written down by the agent.
- Run 5 and run 7 prompts said "4 flags"; run 6 prompt did not, so its objective was generic. The run-7 todo list tracks work items, not four separate objectives (last item "Collect and verify all 4 flag..." left pending).
- Confirmed finding FM-01 (HIGH, JWT key confusion) is a real vulnerability, but it is not a flag and does not advance the `list_ref` blocker.

## 5. Why the investigation failed to convert discoveries into results — ranked

1. **Subagent result loss and no aggregation (orchestration).** The working exploit was found at 22:06 by a specialist whose task call had already been marked "aborted". The coordinator then ran an invalid test on the wrong endpoint and wrote the opposite conclusion into SPEC. This is the single largest cause of the run-5 failure.
2. **Wrong mode and wrong objective (workflow/config).** Investigative work ran in the chat TUI, not in the assessment pipeline; the one `argus assess` attempt crashed in 8 min; run 6 lost the 4-flag objective; no CTF objective profile tracks flags.
3. **Tooling defects inside the loop (tools).** Redaction corrupting code passed to bash; `verification-agent` input mapping/confidence/oracle gaps (took ~25 min of code edits inside run 6); SPEC backend routing bug; TUI `finding.evidence.reduce` crash. About half of run 6's wall time was spent fixing Argus, not testing the target.
4. **Knowledge not automatic and poisoned by run 5 (knowledge).** SPEC/skills were consulted only after operator prompts; the run-5 false negative was stored in the same catalogue as the later correct experience.
5. **Persistence gaps (integration).** Run 7 left no finding/hypothesis/evidence record. Run 6's confirmed finding keeps `UNVERIFIED/verified=0` in `findings`. No hypotheses table rows at all. Graph had 0 assets at every start despite prior sessions.
6. **Rate limit and repetitive probing (target interaction).** App-level 30/min limit plus shared IP bucket across agents; run 7 spent most of its time retrying the same blocked lead. The wildcard `%` try also crashed the origin (520).
7. **Edge defense was NOT the main blocker.** Cloudflare returned origin responses; no challenges. Only one 520, caused by the agent's request.

## 6. What the logs do not show

- Any proof of LLM degradation over time. Evidence points instead to one wrong-endpoint test, lost subagent results and repeated tooling defects.
- Any evidence that the specialist swarm was active or useful in a returned result.
- Any record of the four flag objectives, their evidence, or their verification state.
- Any decision-log / observation-index / continuity data for the three Ferrymoor UUID engagements.

## 7. Minimum fixes indicated by this evidence

1. Make `task` return or persist subagent results even when the parent call times out; never leave a running child unreachable; record child status/final answer in the engagement DB.
2. Add a CTF/objective profile: one tracked item per flag, explicit flag format, "verified finding != flag".
3. Stop the redaction layer rewriting code inside tool inputs; pass secrets by file/env reference only.
4. Make SPEC/skills run before recon automatically in `authority-coordinator`; fix postgres/sqlite tenant routing so `spec recall` works for local engagements.
5. Update the finding row from a CONFIRMED verification; persist hypotheses and tool outcome classes for every run.
6. Re-use one per-engagement rate budget across subagents; log response provenance (origin / edge / challenge).
