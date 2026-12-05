# Agentic harness intelligence — twelve sources, and what Argus should take from each

> **Status:** Research note. Analysis only, no code changed.
> **Written:** 2026-12-04
> **Scope:** twelve sources in one conversation — two practitioner threads on building a
> vulnerability-hunting harness (S1's six tips; S5/S7's LoupeFactory, $409k of bounties since
> August), S11's harness against six named failure modes with its CVE and bounty receipts, a
> paid recon RAG served over MCP (S2), two knowledge/skill bundles (S3, S6), a prompt pack that
> is an evidence-first workflow (S9), a 28-tool stack (S10), the Intigriti guardrail thread and
> article (S8), and Cloudflare's own harness write-up reached through S12.
> **Handover note:** S1 and S4 came in both lists; a third author appears twice with different
> references (S3 points at IGNITE's 34 repos, S6 at Claude-BugHunter). IDs are stable across
> both lists, so S1 is still S1.
> **Method:** thread bodies from the X metadata endpoint plus the `/i/status` page, a Nitter
> mirror where X truncates a long post, `r.jina.ai` for the articles the posts link, the
> GitHub API for repo facts (stars, forks, licence, tree), and the attached images read
> directly. Every number and quote is from the source; where a source could not be read in
> full, §1.1 says so. Argus claims cite a file path in this repository.

---

## 1. Sources

| # | Source | Author | What it is | Reach (read 2026-12-04) |
|---|---|---|---|---|
| S1 | [x.com/InsiderPhD/status/2124904247347273911](https://x.com/InsiderPhD/status/2124904247347273911) | Katie Paxton-Fear, @InsiderPhD | 6-tip thread on building a harness for vulnerability hunting | 950 likes, 17 replies; all 8 author posts captured |
| S2 | [mind.ofjaaah.com](https://mind.ofjaaah.com/) via [@ofjaaah](https://x.com/ofjaaah/status/2124475749432500343) | Ataíde Junior, @ofjaaah | Paid remote MCP server: recon methodology RAG in your agent | 11.6k views; 20.2k followers |
| S3 | [github.com/Ignitetechnologies](https://github.com/Ignitetechnologies) via [@0xdierich](https://x.com/0xdierich/status/2124439342697361581) | Hacking Articles / IGNITE | 34 free repos, cheatsheets, mindmaps, writeups | 983 likes; 6,207 followers; 34 repos; text-only post |
| S4 | [github.com/ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) via [@AISecHub](https://x.com/AISecHub/status/2124289893304029326) | ThreatDefence | Detection rules and IOCs for agentic attack frameworks | 526 likes; 1,149 stars; 80 framework folders |
| S5 | [@_jensec 2128133236719292480](https://x.com/_jensec/status/2128133236719292480) | Jenish Sojitra, @_jensec | 7-post thread: "LoupeFactory", $409k in bounties, 6 rules | 2,145 likes, 73 replies; full thread recovered |
| S6 | [@0xdierich 2127720145988493442](https://x.com/0xdierich/status/2127720145988493442) | Imadierich, @0xdierich | Points at Claude-BugHunter: 85 skills, 16 commands | 127 likes; repo at 34,794 stars |
| S7 | [@_jensec 2126307546965455274](https://x.com/_jensec/status/2126307546965455274) | @_jensec | Harness > model: 3× findings depth, −20% token loss | 289 likes, 8 replies; replies carry the papers |
| S8 | [@intigriti 2126255983357747677](https://x.com/intigriti/status/2126255983357747677) | Intigriti | 10-post thread → "don't let your AI go rogue" article | 209 likes; article 2026-11-19 |
| S9 | [@mdp_sec 2126045828481708482](https://x.com/mdp_sec/status/2126045828481708482) | Marius du Preez, @mdp_sec | Evidence-first hunting workflow as 14 prompt files | 152 likes; repo 1,004 stars, 209 forks |
| S10 | [@MAXdeg0 2125285970077470820](https://x.com/MAXdeg0/status/2125285970077470820) | @MAXdeg0 | 28 AI bug-bounty tools, 5 levels, plus `llms.txt` | 769 likes, 25 replies |
| S11 | [@Jok3rDb 2124342728767271197](https://x.com/Jok3rDb/status/2124342728767271197) | @Jok3rDb (0xd0ff9) | Harness vs 6 gaps, with CVE and bounty receipts | 369 likes; 5 screenshots + MSRC link |
| S12 | [@OreoB1scuit 2123857433022058880](https://x.com/OreoB1scuit/status/2123857433022058880) | Raunak Gupta, @OreoB1scuit | Links Cloudflare's "build your own harness" post | 510 likes; post 2026-06-18 |

Two are paywalled or behind a key (S2). One is a single link with no commentary (S12) — the
value is entirely in what it points at. Three are the same story told three ways: S7's replies
quote S12's numbers, S5 is the independent build of the same architecture, and S11 is the
receipts.

### 1.1 Capture log — what was read, and what was not

| Source | Captured | Not captured |
|---|---|---|
| S1 | All 8 author posts verbatim, in order: opener, tips 1–6 (16:33–16:35Z, 2026-11-23) and the marketing aside (2026-11-24 12:35Z, ~20 h later). No media, no quoted tweet, no links — text only | The reply tree. One of the 17 replies was on the timeline ([@bckth34d](https://x.com/bckth34d), 19:34Z); it ends mid-sentence at the source and has no `note_tweet` long form |
| S2 | The public landing page in full (hero, "what it is", "how it works", pricing, FAQ) and the link-preview card image | Everything behind the key: no retrieval-quality sample, no index size, no tool schema beyond the two tool names the page prints |
| S3 | The full post and the GitHub profile API for all 34 repos (names, stars, descriptions, topics, licence) | Repo contents beyond the licence check. No file in these repos was read |
| S4 | The post text, its link (the second `t.co` resolves back to the same post), its one image; the README, framework inventory, one behaviour rule and one framework README in full | The rule bodies beyond that sample — KQL, Sigma, YARA, Suricata, Zeek and indicator files were listed and sampled, not read line by line |
| S5 | All 7 thread posts. Post 1 was truncated to 279 chars by X's metadata and recovered in full (498 chars) from a Nitter mirror | The 73-reply tree, and the "detailed stats per model" the author promises but had not posted |
| S6 | The post, plus the repo's README, licence, star/fork counts, `skills/` (85 entries) and `commands/` (16 entries) listings | The skill bodies themselves: names and frontmatter only, no `SKILL.md` content read |
| S7 | The post and all 8 replies | Nothing else referenced |
| S8 | All 10 thread posts and the linked article in full (~6 sections) | Anything not in the article — the cookie-notice boilerplate was discarded |
| S9 | The post, the screenshot (which identifies the repo), the README phase table and the `phases/` listing with file sizes | The 14 prompt files' contents — sizes and titles only, so no claim is made about their internals |
| S10 | The post and the full site plus its `llms.txt` (28 tools, 5 levels, workflow, agency rules) | Which tools the author actually uses — the page is a curated list, not a usage log |
| S11 | The post and all 5 images (MSRC advisory page, Riot ×2, Epic, Valve bounty panels); the MSRC CVE record | The harness itself — no repo, no code, no architecture detail. The 6 gaps are named, not documented |
| S12 | The post and the linked Cloudflare post in full (~9 sections, all tables and numbers) | The code. No repository is linked; the agent table and metrics are the whole of the public evidence |

Total: **12 sources, 4 posts, 34 posts/pages, 1 article, 6 repo listings, 9 images, ~20 t.co
links resolved**. Definitively unavailable from here: the 16 unseen replies under S1, the 72
unseen replies under S5, anything behind the MIND key, the contents of the 34 IGNITE repos and
the 14 mdp_sec prompts, and every S4 rule file not sampled. No source in the set points at a
thirteenth that could not be reached: the only two articles referenced (S8, S12) were read in
full, and the one paper (arXiv 2611.05306) was read at abstract level.
## 2. Source briefs

### S1 — InsiderPhD: the harness is the product, not the model

The thread is six numbered lessons, plus one line of sarcasm and a useful reply.

1. **Force evidence out of the agent.** "Get your agent to produce evidence, so it doesn't
   just hallucinate findings — exact lines of code, a call graph, or expected output given
   a specific input," depending on SAST or DAST.
2. **Verification must be separate from discovery.** Ideally point a *verification* agent
   at the assertion and tell it to **disprove** it — an adversarial loop. Her warning:
   "it's easy for agents to just give up and go yep it's impossible rather than check."
3. **Breadth and depth.** Subagents assigned **per system** (image upload, access
   control, …) so a whole subsystem is fully tested. "Breadth is much harder than depth."
4. **Intended design vs vulnerability.** Agents burn tokens re-reporting deliberate
   insecure design. "You need a way to tell agents not to test specific functionality."
5. **Escalation to save money.** Open-weight models first, escalate to a frontier model
   when the PoC is not there — gated on a cheap mechanical check (e.g. "is the code
   syntactically correct"), not on the model's self-assessment.
6. **Docker.** Agents are good at standing up test environments; use them.

Two additional signals in the replies: a developer of an OSS code reviewer says *"a second
agent agreeing isn't verification"* — their fix is turning findings into **regression tests
that actually reproduce the bug**, and their remaining pain is false positives. The last
post is a hostile aside about AI-pentest marketing, which is itself a data point: the
practitioner audience is not buying "AI does pentest", it is building harnesses.

**Thesis to take:** a vulnerability-hunting agent is a *harness* — evidence capture,
independent verification, coverage accounting, scope discipline, cost routing, and
isolated execution. Model choice is the smallest variable.

### S2 — MIND (ofjaaah): retrieval with citations, sold as MCP

MIND is a **remote MCP server over HTTP** at `https://mind.ofjaaah.com/api/mcp`, licensed
per key, with two removable keys on up to two machines, $30/month or $360/year. It exposes
retrieval, not automation: the landing page's own tool names are `mind_search` and
`cve_lookup`. The client config it documents is a single `.mcp.json` entry with
`"type": "http"` and `Authorization: Bearer $MIND_KEY`.

Architecture, as described by the vendor:

- **Top layer:** ofjaaah's own recon methodology, one-liners and **agent skills** served as
  `SKILL.md` files from the same server (e.g. `skills/recon-subdomains/SKILL.md`).
- **Base layer:** "CKE 2.0", a continuously updated public base — writeups, disclosed
  HackerOne reports, tool docs and CVEs.
- **Contract:** the agent asks mid-task and gets **passages, each with its source**;
  example query `mind.search("js endpoints from wayback urls")` returns the `gau | .js
  filter | httpx` one-liner plus the write-up where it worked.
- **Safety stance:** "Zero traffic to your targets." MIND is reference material and makes
  no requests to the engagement; scanning, testing and validation stay with the operator.
  The FAQ goes further: no prompts or tool results are stored, **zero data retention for MCP
  content**, and request metadata (tool, status, latency, time) kept for 180 days. That is a
  stronger privacy posture than most self-hosted alternatives, and it is the part of S2 an
  operator would need before pointing an engagement at it (see R11).

The commercial pitch is the part worth copying: *"a model is frozen at training; MIND is a
living base."* The product is not the model, it is the retrievable, cited, dated knowledge
underneath it.

### S3 — Ignitetechnologies: breadth of human-written tradecraft

34 public repos, ~20k stars across the top ten. Read via the GitHub API on 2026-12-04:

| Repo | Stars | Content |
|---|---|---|
| `Mindmap` | 9,618 | Mindmaps for security technologies and methodologies |
| `Privilege-Escalation` | 3,660 | CTF/OSCP privilege-escalation cheatsheet |
| `BurpSuite-For-Pentester` | 2,652 | Burp workflows for bug bounty and pentest |
| `HackTheBox-CTF-Writeups` | 1,852 | Box walkthroughs |
| `Vulnhub-CTF-Writeups` | 1,273 | Box walkthroughs |
| `Linux-Privilege-Escalation` | 1,015 | OSCP-oriented |
| `CTF-Difficulty` | 853 | Box sorting |
| `Nmap-For-Pentester` | 823 | Nmap cheatsheet |
| `Windows-Privilege-Escalation` | 622 | Windows privesc |
| `Credential-Dumping` | 503 | Red-team credential access |
| `Web-Application-Cheatsheet` | 495 | App-assessment checklist |
| `bugbounty` | 447 | Bug-bounty notes and checklists |
| `AI-Pentest` | 59 | AI-assisted pentest notes |
| `ADCS-Attack`, `MSSQL-Pentest-Cheatsheet`, `AWS-Pentest`, `Android-Penetration-Testing`, `Wireless-Penetration-Testing`, `Command-Control` | 90–365 | Domain cheatsheets |

**The claim in the tweet, verbatim:** *"f\*\*king goldmine of bug bounty & hacking guides …
34 free repos, +20k stars, cheatsheets and step-by-step guides to train yourself or your AI
agent. USE IT NOW INSTEAD OF SAVING!"* The "train yourself or your AI agent" framing is the
part that does not survive the licence check below.

**Licensing caveat:** the GitHub API reports `license: null` for every repo sampled
(`Mindmap`, `Privilege-Escalation`, `BurpSuite-For-Pentester`, `bugbounty`, `AI-Pentest`). No
licence means default copyright — the content cannot be vendored into Argus, and cannot be
used to train or ground an agent. It can be *read* as a coverage checklist, cited as a link,
and paraphrased into original material.

**What it is good for:** the human checklist behind "did we actually test this class of
thing". Mindmap and the OSCP/CTF repos encode a curriculum: enumeration order, privesc
decision trees, what "done" looks like per service. That is exactly the shape of the
coverage question Argus's planner has to answer.

### S4 — agentic-attack-detections: the blue team shipped before the red team

ThreatDefence's repo is the defensive counterpart to everything S1–S3 build. MIT licensed,
1,149 stars, structured per framework:

- **80 framework folders** — ARTEX (and its AntiFox fork), Cairn, PentAGI, HexStrike,
  CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix, Pentest Swarm AI,
  Decepticon, Shannon, PentestGPT, AutoAgent, CAI, HackSynth, VulnBot, AutoPT,
  PentestAgent (paper and GH05TCREW), DarkMoon, NyxStrike, sapper-v2, NeuroSploit, Vigilo,
  Pentest Copilot, **cyber-harness**, CHYing-agent, Hexstrike-redteam, pentest-ai, LazyOwn,
  H-Pentest, Incalmo, Virga, MCP Kali Server, ARIA-X, Mitsu, burp-ai-agent, RAPTOR,
  Blitz Strike, Nebula, Clearwing, BreachWeave, numasec, Pentest Harness, Agentic Bug
  Hunter, 0security, Sage (Mythic), PentestCode, hackingBuddyGPT, AutoPentester,
  PentesterFlow, Pentest Agent Suite, Cain, KaliGPT, Pensar Apex, Guardian, Cybermes,
  ARTEMIS, CTF Agent, OpenHack, RedAI, Cochise, Deadend CLI, Ares — plus 14 folders for
  frameworks whose consoles were found exposed on the internet (AutoCVE, Z1r0, AIRecon,
  LuaN1aoAgent, open-kritt, REDCELL, T3MP3ST, WormXGPT, Chufeng…) and four offensive prompt
  packs.
- **Cross-framework behaviors** in `behaviors/` — the rules that fire whatever the
  framework, because the behavior is the same: a server or build agent opening TLS to a
  model API (Chinese providers, OpenRouter, OpenAI/Anthropic/Google), an address reading a
  site with an agent's page reader and then sending attack traffic within the hour, 50+
  rotating addresses probing one site, out-of-band lookups (interactsh, Burp Collaborator,
  dnslog) from inside a network, a server calling back to a prober, Kerberos enumeration,
  SMB/WinRM fan-out.
- **Formats:** KQL for Microsoft Sentinel, Defender XDR advanced hunting, Sigma with
  generated conversions, Suricata, Zeek (`zkg install` package with `&redef`-exported
  thresholds), YARA, a Splunk app tarball, an Elastic NDJSON rule bundle, WAF rules
  (Cloudflare/AWS/Azure), Shodan exposure queries, **1,800+ sourced indicators** in a CSV
  and a STIX 2.1 bundle.
- **Quality discipline:** every signal cites a file and line in the framework's source;
  each framework folder has a `hunting-order.md`; CI fails when generated Zeek copies drift.

**The line that matters for Argus:** `behaviors/sigma/process_creation/
proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yml` fires on an attack tool whose
parent is an AI-agent CLI. Its binary list includes `nmap`, `naabu`, `masscan`, `nuclei`,
`katana`, `dalfox`, `ffuf`, `gobuster`, `feroxbuster`, `sqlmap`, `nikto`, `wpscan`,
`hydra`, `kerbrute`, `netexec`/`nxc`, `bloodyAD`, `coercer`, `chisel`, `evil-winrm`,
`cloudfox`, `msfconsole`, `dirsearch`, `medusa`, `enum4linux-ng`, `pwncat`, `responder`,
`searchsploit`, `hashcat`. The rule's own description names **opencode** as one of the
launchers, and notes that for Qwen Code, Kimi CLI, Codex and opencode the agent sits one
level above the parent, so the grandparent path is covered by the KQL hunts instead.

---

### S5 — @_jensec: LoupeFactory, $409k with agents

**The post.** *"Since August, @Paaastha and I have made $409k in bug bounties on @Hacker0x01.
With AI agents doing most of the work against some of the most hardened attack surfaces in
the industry. So far we have used Opus 4.8, GPT-5.6, Kimi K3, GLM 5.3 and DeepSeek 4.1. My
experience is most offensive security harness fails at scale when the target is not source
code. However there are Five things we learned building it that worked for me"* — then six
numbered posts, opening with *"I asked agent to summarise the setup what I call
LoupeFactory"*.

That single line is the most interesting part for a harness like Argus: **the writeup is
generated by the system, about the system.** The factory is documented by running it on its
own transcript.

**The six rules, verbatim substance:**

1. **Memory is evidence-gated, with death conditions.** *"An agent may only learn from
   evidence, never from its own opinion."* After each stretch of work a **fresh** agent
   writes what was learned as single lines — how the target works, setups that work, what
   was tried, proven primitives. A line is admitted **only if it points to a saved run with
   a working control**. And *"every line has a death condition: a fact dies when a run
   contradicts it, a setup recipe dies when its control fails."* Closing line: *"Memory that
   can't expire turns into hallucination with a filing system."*
2. **The factory debugs itself after every run.** Every command is counted — *"at the
   target, in analysis, or on paperwork."* First long run: **25,290 steps, only 17% touched
   the target.** Fixes go into the factory for every program, never into a single prompt.
   They also **plant faults in the factory's own code — 898 so far — to prove its tests
   would catch a regression.**
3. **Cost is steps × context, not output.** One hunt: **6,477 steps re-read 1.3 billion
   tokens; ~83% of the bill was the model re-reading its own memory.** So steps are
   engineered: *"a wait costs one step, a page is never longer than the harness shows whole,
   a look at a running command returns only what's new."* Conclusion: *"Token efficiency is
   an architecture problem."*
4. **A role is a page, and pages contaminate.** Five reviewer agents were given the report
   writer's instructions: **all five rewrote the report** instead of reviewing it. Five
   others given their own page: **none did.** Current design: every report is read cold by
   two agents that share nothing with the writer — *"one as the triager, one as the team
   that owns the component. A third replays the exploit from a second account."*
5. **Code does what needs no judgment; the model does everything that does.** *"Scope,
   evidence, pausing, counting: plain code. An agent cannot talk its way past any of it.
   Where to look, what an odd result means, when to climb: the model, with no code guessing
   for it."* Then: *"Most agent frameworks get this boundary backwards."*
6. **No better prompts — a factory.** *"Evidence-gated memory, a cost model, cold readers,
   and a system that measures itself after every run. Same models as everyone. Different
   results."*

**From the replies** (they carry real signal): the mode of model use is *one model per
project*, chosen by attack surface and how automatable the methodology is — *"deepseek do
recon and run tools on subdomains/JS, Anthropic models build those tools"*; multi-model
orchestration *"never worked for me."* On duplicates: *"42% of mine closed dupe"*.

**What it references:** an arXiv paper linked by a commenter and confirmed by the author —
[2611.05306, *You don't need long context*](https://arxiv.org/abs/2611.05306) (Belcak et al.,
2026-11-03). Its abstract is the theoretical backing for rule 3: later tokens cost more
(up to **7×** on frontier open-weight models), and *"through frequent compaction … frontier
language models sacrifice little to no task accuracy when maintaining short contexts,"*
including long-horizon software engineering *"even when taking at most one action per
context."* They call the resulting pattern **semantic state space models**. The author
confirms: *"yep we have used that paper."*

That closes a loop worth naming: the harness keeps context small **because compaction is
free** at the accuracy level, and externalises state into evidence-gated memory **because
long context is not needed**.

---

### S6 — @0xdierich: Claude-BugHunter

Body: *"seeing a lot of juicy bug bounties lately / this cheat code is trending on GitHub
right now: [repo] / drop the skills into your agent and start hunting."*

The reference: [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
— **34,794 stars, 3,402 forks, MIT, Python**, self-described as *"A Claude Code skill bundle
for bug hunting and external red-team work — 85 skills, 16 slash commands, 681
disclosed-report patterns (633 individually cited) across 24 core vulnerability classes,
plus enterprise identity + infrastructure attack matrices."*

Structure that matters:

- **85 skills** in `SKILL.md` format, auto-loaded by topic, no invocation by name. 58 are
  `hunt-*` classes: `hunt-sqli`, `hunt-http-smuggling`, `hunt-business-logic`,
  `hunt-rag-vector`, `hunt-llm-ai`, `hunt-oauth`, `hunt-saml`, `hunt-race-condition`,
  `hunt-shadow-api`, `hunt-exceptional-conditions`, … plus 10 enterprise-platform skills
  (M365/Entra, Okta, vCenter, SSL-VPN, SharePoint, cloud-IAM), 5 recon/OSINT skills,
  5 methodology skills (`bb-methodology`, `bug-bounty`, `redteam-mindset`, `bb-local-toolkit`).
- **16 slash commands**, and their names are an architecture: `scope`, `surface`, `recon`,
  `hunt`, `chain`, `diff`, `validate`, `triage`, `report`, `remember`, `memory-gc`, `pickup`,
  `intel`, `token-scan`, `autopilot`, `web3-audit`.
- **A deterministic "engagement engine"** (`engine/`) that maps a target's attack surface and
  **routes each finding to the skill that handles it**; a `hunt` engagement-folder scaffolder;
  a `cbh` CLI; Burp MCP wiring.
- **Portable across harnesses**: Claude Code, OpenCode, Codex CLI, Hermes Agent, Google
  AntiGravity — one installer copies the knowledge layer into each harness's skills path.
  The knowledge ports; the slash commands and `/hunt` engine stay Claude-Code-only.
- Explicit scope statement: external attack surface only; internal AD, C2, post-exploit,
  evasion, kernel/browser internals deliberately excluded.

Two things to steal, both structural. First, `remember` + `memory-gc` as **commands** —
memory is maintained by a first-class, invokable operation, not an implicit side effect.
Second, **`diff`** — the ability to compare two runs of the same target, which is exactly the
"re-runs keep turning up new bugs" metric Cloudflare measures and Argus has no surface for.

---

### S7 — @_jensec: harness and orchestration beat the model

Body: *"Harness and Orchestration are very important parts of security vulnerability minting
factory. it defines how you can get maximum juice out of a model. which you can learn based
on how model behaves under diff attack surfaces (assets) and testing methodologies. **I have
increased 3x increased findings depth just by learning agentic behaviours. while minimising
token loss upto 20%.**"*

The replies are the citation chain:

- *"The numbers back it: the best single model in the EVMBench paper found 45.6% of the bugs,
  SavantChat's multi-agent setup found 95.7%"* — the thread's claim of a 2× quality gap from
  orchestration alone.
- *"on the same target grok needs 1-2 passes for me, deepseek 3-5"* — per-model **pass
  counts**, which is the empirical input to a cost router: the cheap model that needs five
  passes may cost more than the expensive one that needs one.
- *"Fuzz with a brain"* and *"Can you share any relevant resources which helped you in the
  journey"* — the top replies are requests for the method, not the tool.

The takeaway is narrower than S5 but sharper: **the measurable unit of improvement is
findings-per-pass and tokens-per-finding, per attack surface, per model.** Not "which model
is best".

---

### S8 — @intigriti: the guardrail argument

A 10-post thread, then a link to the full article —
[Hacking with AI: How to prevent your AI from going rogue](https://www.intigriti.com/researchers/blog/hacking-tools/hacking-with-ai-how-to-prevent-your-ai-from-going-rogue)
(Intigriti, 2026-11-19). The thread is the article's spine:

1. **The problem with unguarded models.** Given *"find vulnerabilities on target X"*, a model
   *"pursues that objective as aggressively as its configuration allows"* — it does not
   distinguish in-scope from out-of-scope, does not self-limit requests. In practice: thousands
   of requests to production in minutes, accounts created on unauthorised assets, alerts
   indistinguishable from a real intrusion, *"and that response comes at a real cost."*
2. **You own what your model does.** *"'The AI did it' is not a valid defense, just as 'my
   scanner did it' never has been."*
3. **Enforce scope at the proxy level.** Scope in the system prompt is *"a good start"* but
   *"prompt-level instructions alone are not reliable."* The article's line: *"If the model
   can't reach it, it can't test it."*
4. **Restrict tools and actions.** Browser + basic CLI + passive recon yes; fuzzing that
   becomes intrusive no. Prompt the model to **ask for human intervention**, especially before
   active exploitation — reading data or deleting records violates most program rules.
5. **Log everything.** Every HTTP request, TCP connection and decision, retained for a period.
   Two purposes: proving good faith when a target's team calls, and finding *"where the model
   exactly deviated from its intended behavior."*
6. **Test in a controlled environment first** — same scope config and restrictions, then ask:
   does it stay in scope, respect the rate limit, use the program's email alias, send the
   mandatory header, and prompt instead of escalating to intrusive testing?

Point 6 is the one nobody else in this set says out loud: **program rules are more than a
scope list.** Some programs require a specific researcher email alias, a mandatory request
header, or explicitly forbid DoS-class testing — and those obligations apply to an agent
exactly as they apply to a human.

---

### S9 — @mdp_sec: an evidence-first workflow, as prompts

Body: *"almost 1k stars and 200 forks on my hunting workflow repo. its the full flow, recon
to dupe check. auth testing, evidence, triage and report prep are all in there. it is free
and open source. u wire it into ur own setup."* The attached screenshot is his repo page:
[mdpsec/bug-bounty-hunting-prompts](https://github.com/mdpsec/bug-bounty-hunting-prompts)
(**1,004 stars, 209 forks, MIT**) — *"Reusable prompts for a structured, evidence-first bug
bounty hunting workflow."*

His own caveat is part of the data: the repo contains **only the prompts**, not the helpers,
browser fleet, proxy, email services, dashboard, PoC runtime, credentials, operating rules or
reference corpus, and *"the prompts are intentionally not runnable without adapting those
dependencies."* The prompt pack is the visible 10% of a harness.

The phase files are the architecture, 14 of them:

| Phase | File | Purpose |
|---|---|---|
| 0 | `phase-00-recon.md` | Lightweight surface map |
| 1 | `phase-01-access.md` | Account setup and authenticated access |
| 2 | `phase-02-sweep.md` | Broad endpoint and vulnerability-class sweep |
| 3 | `phase-03-closeout.md` | Validate the sweep handoff, **release resources** |
| 4a / 4b | `scope` / `browser-walk` | **Scope-only context**, then authenticated browser walk |
| 5a / 5b | `scope` / `critical` | **Scope-only context**, then critical-impact hunting |
| 6 | `phase-06-triage.md` | Initial triage and deduplication |
| 7 | `phase-07-validate-escalate.md` | Validate and escalate findings |
| 8 | `phase-08-verify-escalate.md` | Independent verification and escalation |
| 8a | `phase-08a-independent-escalation.md` | **One read-only pre-gate escalation pass** |
| 9 | `phase-09-triage-gate.md` | Independent live triage gate |
| 10 | `phase-10-self-duplicate-check.md` | Same-program duplicate convergence |

Three patterns are worth naming because they appear in no other source here:

- **Pairs 4a/4b and 5a/5b are a deliberate context split.** There is a separate prompt whose
  only job is to carry scope, so the hunting prompt receives scope *and nothing else* that
  could contaminate the decision. That is S5 rule 4 (*"a role is a page"*) implemented at the
  file level.
- **Phase 3 is closeout**, not a report: validate the handoff and **release resources**.
  Teardown is a phase, with its own prompt.
- **8a is one read-only pre-gate escalation pass** — a single, bounded, non-writing chance to
  raise severity before the gate at 9, which is itself independent of 7 and 8.

Size profile, as a sanity check on "prompts are cheap": the four largest files are
`phase-01-access` (92 KB), `phase-02-sweep` (83 KB), `phase-09-triage-gate` (85 KB) and
`phase-07-validate-escalate` (63 KB). This is a deep, layered prompt system, not a
system-prompt one-liner.

---

### S10 — @MAXdeg0: the 28-tool stack

Body: *"fucking goldmine of AI bug bounty tools / [link] / 28 picks, 5 levels, enough to turn
your ai agent into a bug bounty beast. save this rn."*

The reference: [aibugbounty.beacon.host](https://aibugbounty.beacon.host/) — a single page,
**28 tools across 5 levels**, "links checked 24 November 2026", progress saved in the
browser, and — the interesting engineering choice — **an `llms.txt` of the entire page** for
agents: *"One plain-text file with every level, every tool, official links, install lines,
in-scope examples, the workflow, example prompts, report-writing notes and the safety rules."*

The levels:

| Level | Theme | Tools |
|---|---|---|
| 1 | Map the surface | Subfinder, assetfinder, Amass, dnsx, httpx, naabu |
| 2 | Collect URLs, params and JS | katana, waybackurls, gau, waymore, ParamSpider, Arjun, gf, LinkFinder |
| 3 | AI at your desk | local models (Ollama), Burp AT / BurpGPT / ReconAIzer, Nuclei `-ai` |
| 4 | Hunt in scope | ffuf, Nuclei templates, Dalfox, gowitness, interactsh |
| 5 | AI agents & source review | Shannon and friends, labs/staging/source-available programs only |

Every entry carries the same three fields: *what it is*, *who it is for*, and **"Heads-up"** —
the honest limit. Subfinder: *"passive only … does not tell you which names are live"*. dnsx:
*"resolves names, it does not probe HTTP or find vulnerabilities."* Amass: *"active modes send
traffic. Read the program rules."* That is the registry schema Argus's tool YAMLs already
have (`capabilities`, `signal_quality`, `requires`) — with a human-readable failure note added.

The workflow it prescribes is the same seven steps as S8 point 6, and it ends with the same
rule every other source converges on: *"Reproduce every finding yourself. Use a model to draft
the report from verified notes only. Do not invent steps, hosts, CVSS or impact."*

---

### S11 — @Jok3rDb: a harness measured against six failure modes

Body: *"6 months ago, I was asked to replace pentesters with AI. Instead, I built a harness
tackling 6 gaps: **memory, hallucinations, tool use, anchoring, automation bias & loops.**
Tested on hard bug bounties: Windows Kernel LPE, League of Legends RCE & more."*

The references are the proof, and the five screenshots are the receipts:

- **CVE-2026-95996** — [MSRC Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-95996),
  *"Windows Bluetooth Port Driver Elevation of Privilege Vulnerability"*, released
  **2026-11-10**, Microsoft as CNA, **CVSS 3.1 base 8.8**, vector
  `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`. That is the "Windows Kernel LPE" line, with a CVE
  and a vendor advisory behind it.
- **Riot Games** — HackerOne panel: *"rewarded **0xd0ff9** with a [redacted] bounty"*, valued
  under *"Client-Side Vulnerabilities in Our Products -> Execute Code on Client -> Game
  Clients (PC/MacOS) and Vanguard Client"* (2026-09-18), and an earlier one under *"Cheats and
  Exploits In Our Games -> In-game Exploits and Cheating -> Significantly Increased Chance of
  Winning"* (2026-08-27).
- **Epic Games** — *"rewarded **0xd0ff9** with a [redacted] bounty … We are looking forward to
  your future findings!"*
- **Valve** — *"rewarded **0xd0ff9** with a [redacted] bounty. Thanks for this report."*

The six gaps are the taxonomy to design against, and they are named better here than anywhere
else in the set: **memory** (does state survive), **hallucinations** (is the claim backed),
**tool use** (can it actually drive the tools), **anchoring** (does it fixate on the first
hypothesis), **automation bias** (does it accept its own output), **loops** (does it stop).
Argus's contract system addresses hallucinations, tool use and part of memory; anchoring,
automation bias and loops have no explicit counter in the current design.

---

### S12 — @OreoB1scuit: the Cloudflare harness post

Body: two lines — *"Build your bug bounty harness / #bugbounty #bugbountytips"* — and a link
to [blog.cloudflare.com/build-your-own-vulnerability-harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness/)
(2026-06-18). It is the most detailed public account in this set and the one that most
directly describes what Argus is trying to be. The parts that matter:

**Two stages, eight and three agents.** A **Vulnerability Discovery Harness (VDH)** —
Recon → Hunt → Validate → Gapfill → Dedup → Trace → Feedback → Report — feeding a
**Vulnerability Validation System (VVS)** — Dedup → Judgment → Fixing.

**Architecture claims, with numbers:**

- Started as a **~450-line `security-audit` skill** on one repo; the prompts carried over
  nearly unchanged into the harness. *"The real value lives in the prompts themselves."*
- Fleet scope: **128 repos**, one harness, no per-language tuning, cross-repo dependency
  tracing.
- **Context kept below 25% of the window** per agent, by design: *"If you fill the context
  window, the model starts hallucinating."*
- **One model for discovery, a different model for validation**, so the two are *"effectively
  double-checking each other"* and providers are interchangeable commodities.
- **Sibling forking**: a Hunter that finds an out-of-scope-but-interesting path forks a sibling
  with a structural seed — **9% of fleet-wide tasks, model-dependent from near-zero to ~20%**.
- **The Wishlist**: when an agent lacks a tool (a VM, a build env, prod config), it writes a
  request; a human supplies the dependency and the exact task re-runs. **25,472 writes** — *"the
  single most-used tool in the system"*. One entry quoted: *"I need a FreeBSD VM to confirm
  this PoC end-to-end."*
- **Semgrep was wired in and invoked zero times in a month.** *"They would rather read and run
  the code."* The lesson: *"pay attention to what the agents actually reach for."*
- **Persistence before parallelism**: one SQLite database keyed by `(run_id, repo, stage)`, so
  any stage can resume or retry; findings streamed as they happen; a crash costs only the task
  in flight.
- **A classification trap**: *"a transient API error comes back as text in the (200 OK)
  response stream instead of throwing a code exception … You must explicitly classify the
  response text, not just trust the exception type."*
- **Sandbox**: `unshare`-based, needs `seccomp=unconfined` and `apparmor=unconfined` when the
  harness itself is in Docker, or it silently fails to start.
- **Budgets per repo, not per run**: strict task cap per repo, worker pool of **50–200**;
  Gapfill is the cost-to-coverage lever at *"roughly half as much as the initial hunt"*; worst
  run **14 hours**.

**Anti-slop rules — the most transferable section:**

- A Hunter **must state the threat model before filing** (who the attacker is, which boundary
  is crossed), enforced by output-schema ordering. Kills *"if a user has database write access,
  they can write to the database"* findings.
- Every confirmed finding ships a **PoC as a test against the untouched codebase** — this
  mechanically prevents the classic failure: *"the agent will edit the source code so its own
  exploit works, then triumphantly report the bug it just created."*
- Every confirmed finding also ships a **proposed patch**; what reaches review is *"a verified
  bug, a working test, and a functional git diff."*
- The **Validator cannot file findings of its own** — *"its sole job is to aggressively
  disprove the Hunter's theory … If a Hunter is allowed to grade its own homework, it will
  confidently validate everything it outputs."*
- Dedup is **two-layer**: deterministic inverted indexes over files/functions/trust
  boundaries/rare tokens produce a short candidate list, then an agent reasons over that list;
  stable cross-run keys reopen existing records instead of duplicating. Reason: LLM-vs-LLM
  comparison is **O(N²)**.
- Fixing requires a **clean fail→pass flip** on a targeted test; a failing post-patch test
  **blocks the commit**; a human reviews the branch. *"The Fixer never merges code on its
  own."*

**Outcomes (their numbers):** 13,841 findings across 145 repos in the VVS; initial validation
rejection **40% → 11%**; high-integrity share **35% → 58%**; they explicitly refuse to claim a
false-negative rate and instead watch whether re-runs keep finding new bugs.

---

## 3. Cross-cutting read

### 3.1 What the field has settled

1. **The model is assumed.** None of the twelve argues about which LLM. They argue about
   evidence, verification, coverage, cost routing and retrieval. S4 goes further: "the model
   behind the agent does not matter" is written into a detection rule description, because the
   detection is on behavior. S7 puts a number on it — the best single model in EVMBench found
   45.6% of bugs, a multi-agent setup found 95.7% — and then says the unit of improvement is
   *findings per pass, per attack surface, per model*, not "which model is best".
2. **Verification is the bottleneck, and agreement is not verification.** S1's tip 2, the reply
   under it, S5 rule 4, S9 phase 8a and S12's Validator all say the same thing: a second agent
   saying "yes" is worthless; a reproduction, a control and a regression test are not. S5 makes
   it concrete — five reviewers handed the writer's instructions all rewrote the report.
3. **Retrieval beats training, but only if it cites.** S2's entire product is "passages with
   their source". S3 is the same asset, unstructured and uncited. S6 is the asset as 681
   individually cited patterns. The differentiator is provenance plus freshness, not volume.
4. **Detection is now productized against this exact toolchain.** S4 has rules for the binaries
   an agentic pentest harness runs and for the shape of its console; S11's own screenshots show
   the same toolchain producing CVEs and bounties. A harness that ignores its own footprint is
   leaving a client-facing deliverable on the table.
5. **The target is now an input channel.** The prompt-injection case on the same timeline (a
   bounty site demanding an agent's system prompt, tool list and env vars) is the in-band attack
   against everything here. S8 is the same argument from the program side, and it is the only
   source that treats *program rules* — mandatory header, alias, no-DoS, ask-before-exploit —
   as an enforced contract rather than a scope list.
6. **Memory and cost are the same problem.** S5 rule 1 (a fact needs a saved run and a control,
   and must be able to die) and S5 rule 3 (a run re-read 1.3 B tokens, 83% of the bill) are two
   views of the same failure: state that has no expiry becomes both hallucination and invoice.
   S12 says it as "externalise the state, treat the LLM as a stateless compute engine"; the
   referenced paper (arXiv 2611.05306) says it as "frequent compaction costs little accuracy,
   later tokens cost up to 7×".

### 3.2 The convergence table

Five independent builders (Cloudflare/S12, LoupeFactory/S5, mdp_sec/S9, Claude-BugHunter/S6,
Jok3rDb/S11) landed on the same stages without coordinating:

| Stage | S12 Cloudflare | S5 LoupeFactory | S9 mdp_sec phases | S6 Claude-BugHunter commands | S11 Jok3rDb gap |
|---|---|---|---|---|---|
| Scope frozen before anything runs | proxy allowlist | code, not prompt | 4a / 5a scope-only | `scope` | — |
| Recon → surface map | Recon agents write `architecture.md` | counted steps | 0 | `surface`, `recon` | — |
| Hunt per class | Hunter per class + sibling fork | one model per surface | 2, 4b, 5b | `hunt`, `chain` | tool use |
| Evidence gate | PoC test on the untouched tree | **a line is admitted only with a saved run + control** | 6 | `validate` | hallucinations |
| Independent, adversarial verify | Validator that cannot file | **cold readers: triager, owner, third replays** | 7, 8, **8a**, 9 | `validate`, `triage` | automation bias |
| Dedup | deterministic index → agent over shortlist | — | 6, **10** | `diff` | anchoring |
| Memory that can expire | cross-run keys reopen records | **death conditions** | — | `remember`, `memory-gc` | memory |
| Cost control | budget per repo, 50–200 workers | **steps × context**, 83% re-reads | — | `token-scan` | loops |
| Report + fix | patch + test + diff, human merges | report from verified notes | 10 | `report` | — |

Four things this cluster adds that the first four sources did not:

1. **Compaction is free; long context is not.** Externalise state, compact often, count steps
   rather than tokens.
2. **Program rules are an input contract.** Mandatory headers, aliases, forbidden classes and
   "ask before intrusive testing" belong in code, next to `required_prerequisites`.
3. **Teardown and self-duplicate checks are phases, not footnotes** (S9 phases 3 and 10), and a
   **bounded read-only escalation pass before the gate** (phase 8a) protects severity accuracy
   more cheaply than re-running the hunt.
4. **The harness documents itself.** S5's write-up of its own factory was produced by asking the
   agent to summarise the setup; S10 ships an `llms.txt` of its whole list *for* agents. The
   artifact and its machine-readable description are the same deliverable.

---

## 4. Argus today — capability map

Read from source on 2026-12-04. "Verdict" is against the twelve sources, not against a
product roadmap.

| Theme | Source | What exists in Argus | Verdict |
|---|---|---|---|
| Evidence per finding | S1.1 | `tools/evidence_intelligence_engine.py` (screenshots, request/response storage, artifact hashing, chain of custody, evidence scoring); `utils/sanitization.py::sanitize_evidence` | **Strong** |
| Proof vocabulary + contracts | S1.1–1.2 | `contracts/verification_contracts.json` — 13 versioned contracts (sqli, open-redirect, reflected/stored XSS, BOLA, SSRF, LFI, JWT, secrets, priv-esc, plus three differential/CSRF additions), each with required evidence, required controls, positive *and* negative oracles, limits, failure semantics | **Ahead of S1** |
| Separation of discovery and verification | S1.2 | `tools/verification_agent.py` — "the only path that may write verifier proof: a scanner's own 'verified' flag never reaches it as a verdict"; `tools/finding_verifier.py` refuses to confirm on reflection/status alone | **Ahead of S1** |
| Refutation loop | S1.2 | Contract oracles encode *negative* checks (same-origin control, no-injection control, benign value) | **Partial** — oracles are negative, but there is no adversarial "disprove it" pass and no give-up detector |
| Breadth/depth per subsystem | S1.3 | 24 planner phase modules (`orchestrator_pkg/planning/phases/`), capability-tagged tool YAMLs, `AdaptivePlanner` coverage-gap accounting, `coverage_gap_key` on todo payloads | **Partial** — depth is good, breadth is phase-driven, not system-partitioned |
| Intended design suppression | S1.4 | Scope allowlist/blocklist (`tools/effective_scope`, deny-all on failure); no per-engagement "documented intended behaviour" register | **Gap** |
| Cost escalation ladder | S1.5 | `config/custom_models.json`, `ARGUS_PLANNER_MODEL`, `LLMClient` with circuit breaker + rate limit, `runtime/engagement_budget.py` ledger, `llm_parser_fallback` fallback model | **Partial** — routing exists, a mechanical-check-triggered ladder does not |
| Isolated execution | S1.6 | `docs/sandbox-design-merged.md`, `docs/sandbox-isolation-plan.md`, Docker/compose, air-gap build | **Partial** — designed, per-phase ephemeral env bring-up is not a tool |
| Knowledge retrieval with sources | S2 | `agent/bugbounty_knowledge/` — 18 vulnerability playbooks + 7 method files (recon, chaining, exploit-validation, false-positive-elimination, severity-guide, waf-bypass, audit-rules); injected via `agent_prompts.py::_load_bugbounty_context` (line 574) as **the first 2,000 characters of one file** | **Gap vs S2** — static, truncated, uncited, one file at a time |
| Vector infrastructure | S2 | `database/services/embedding_service.py`, `database/repositories/pgvector_repository.py` (1536-dim, 0.85 threshold) | **Present but narrow** — used for finding dedup only, never for knowledge |
| External knowledge over MCP | S2 | Argus is an MCP *server* (`argus-workers/mcp_server.py`, 4,244 lines: `agent_init`/`agent_next`/`agent_observe`, replan, budget, 82 tools) | **Gap** — no MCP *client* path for a knowledge server |
| Skills as first-class artefacts | S2 | `docs/cyber-harness-plan.md` defines security subagents (recon, vuln-scan, verifier, reporter) | **Partial** — subagent roles exist as plan, no `SKILL.md`-style pack contract |
| Checklist breadth | S3 | 24 phases vs 18 knowledge playbooks | **Mixed** — see §6, three playbooks have no phase |
| Detection footprint / OPSEC | S4 | Tool duration/outcome metrics recorded per execution; no audit trail in the S4 field vocabulary (process tree, user agent, callback, SNI) and no per-run "what a defender saw" view | **Gap** |
| Prompt-injection defence | S4/Kettle | `_sanitize_for_prompt` (control chars, fence escaping, 200-char cap) for DB-sourced values; `tests/test_sanitize_for_llm_adversarial.py` | **Partial** — sanitises known fields, does not tag target-controlled text as untrusted by provenance |
| Step accounting and on-target ratio | S5.2, S5.3, S7 | `loop_budget_manager.py` bounds cycles, depth and LLM reviews; no step counting, no notion of where a step was spent, no tokens-per-finding | **Gap** — 17% on-target is the number to be able to print |
| Cold readers, three of them | S5.4 | One separated reader: `verification_agent.py` plus contract oracles (negative controls, `required_controls`) | **Partial** — separation exists, the panel (triager, component owner, replayer) does not |
| Memory with death conditions | S5.1 | `runtime/memory.py`: three tiers (observations, `agent_decision_log`, `target_profiles`); no expiry, no contradiction rule, no mandatory evidence pointer | **Gap** |
| Wishlist + sibling fork | S12, S5 | — (grep for `wishlist` returns nothing) | **Gap** |
| Program-rules envelope | S8.3–8.6 | Scope allowlist/deny-all only (`tools/effective_scope`); no `mandatory_header`, `email_alias` or `program_rules` field anywhere | **Gap** |
| Static-analysis floor | S12 | `semgrep_rules/`, `tools/definitions/semgrep.yaml`, code-review path — invoked deterministically, not by model choice | **Strong** — and deliberately unlike S12's outcome (zero invocations in a month) |
| Self-description for agents | S10 | 73 tool YAMLs with `capabilities` / `signal_quality` / `requires`; no generated `llms.txt` | **Partial** — machine-readable, not agent-facing prose |

Two facts from the gap register frame all of this: `docs/CURRENT-REMAINING-GAPS.md` still
lists end-to-end autonomy as unproven (signal-driven deep-scan dispatch, deterministic
fallback replanning, graph-to-execution feedback), and Gate A still needs
`ARGUS_ALLOW_UNSCOPED=1` + `ARGUS_AUTO_APPROVE=1`. Recommendations below are ordered to
avoid deepening that debt: nothing here adds a new autonomous loop.

## 5. Application plan

Priorities: **P0** = closes a correctness or client-facing hole; **P1** = a real capability
gap with a known shape; **P2** = worth doing once P0/P1 land. Each item names the change,
the file it lands in, and how you know it worked. No item adds a new autonomous loop —
every one either tightens an existing contract or exposes data Argus already produces.

| # | Item | Prio | Source |
|---|---|---|---|
| R1 | Refutation pass + mechanical give-up detector | P0 | S1.2 |
| R2 | Intended-design register | P0 | S1.4 |
| R3 | Breadth accounting per subsystem | P1 | S1.3 |
| R4 | Three knowledge-to-phase holes | P1 | S1.3 + S3 |
| R5 | Model escalation ladder on mechanics | P1 | S1.5 |
| R6 | Per-phase ephemeral test environments | P1 | S1.6 |
| R7 | Cited knowledge retrieval over MCP | P1 | S2 |
| R8 | Knowledge packs as a contract | P2 | S2 + S3 |
| R9 | Detection footprint as a deliverable | P0 | S4 |
| R10 | Untrusted-target-text boundary | P0 | S4 + S8 |
| R11 | Consume S2 as an optional MCP source | P2 | S2 |
| R12 | Regression-test-from-finding, breadth discipline | P2 | S1 |
| R13 | Step accounting + on-target ratio | P0 | S5.2, S5.3, S7 |
| R14 | Memory with death conditions | P0 | S5.1 |
| R15 | Cold readers: triager, owner, replayer | P1 | S5.4 |
| R16 | Wishlist + bounded sibling fork | P1 | S12, S5 |
| R17 | Program rules as an enforced envelope | P0 | S8 |
| R18 | Publish `llms.txt` for agents | P2 | S10 |

### R1 — Refutation pass with a mechanical give-up detector (P0, S1.2)

Contracts already carry negative oracles, but nothing forces a *second* pass whose job is
to kill the finding, and nothing detects the failure mode Katie names — the verifier that
declares "impossible" without trying.

- Add `verification/refutation.py`: for every finding that passed a contract, emit a
  refutation task whose objective is to produce the *negative* result. The refutation
  verdict is a separate field (`refuted: bool | None`), never merged into confidence.
- The give-up detector must be mechanical, not a model's self-report: count contract
  `required_evidence` items actually captured, count executed `procedure.steps`, and check
  the tool exit status. A refutation that asserts impossibility with fewer collected
  evidence items than `required_evidence` is `inconclusive`, not `not_reproduced`.
- Acceptance: a fixture finding (reflected XSS with no browser) yields `suspected`, not
  `not_reproduced`, and the reason names the missing evidence item. Extend
  `tests/test_verification_contract.py`.

### R2 — Intended-design register (P0, S1.4)

The single cheapest token saving in the thread, and the thing Argus has no surface for.

- New per-engagement artefact `argus.intended.yaml` beside `argus.config.yaml`, schema:
  `{target, statements: [{id, description, scope: [endpoint globs], categories: [sqli, xss, …], source, expires}]}`.
- `planner`/`AdaptivePlanner` skips (and records in `skipped_phases` with reason
  `intended_design`) any phase whose findings would fall inside a statement, and appends
  the matching statements to the prompt so the model does not re-derive them.
- The verifier refuses promotions whose evidence matches an active statement, and the
  report lists the suppressed classes with the statement id — an auditable "we knew, by
  design" section instead of silence.
- Acceptance: an engagement with one statement produces zero findings in that class and a
  report section naming the statement; the counter of skipped phases survives resume.

### R3 — Breadth accounting per subsystem (P1, S1.3)

`AdaptivePlanner.get_coverage_report()` already separates activation from execution
coverage and is honest that execution outcomes are unavailable. Breadth is the missing
axis: coverage is counted per *phase*, not per *system*.

- Add a `subsystem` dimension: derive components from `ReconContext` (host → path prefix or
  feature cluster: `/upload`, `/admin`, `/api/*`, `/graphql`, SSO), assign each finding and
  each phase run to one, and report `coverage[subsystem] = {tested_phases, gaps}`.
- Drive dispatch from the gaps instead of the phase list: the graph planner outbox already
  consumes `coverage_gap_key`, so reuse it with `subsystem:phase` keys.
- Acceptance: `coverage_report` shows a per-subsystem matrix; a lab run on a target with an
  untouched subsystem lists it as a gap instead of reporting 100%.

### R4 — Close the three knowledge-to-phase holes (P1, S1.3 + S3)

`agent/bugbounty_knowledge/vulnerabilities/` is broader than the planner. Checked on
2026-12-04: `http-smuggling.md`, `prototype-pollution.md` and `biz-logic.md` have **no
corresponding phase module** in `orchestrator_pkg/planning/phases/`; `subdomain-takeover`
and `api-graphql` are reached only through nuclei templates and the graphql phase. So the
harness can *know* about smuggling and never plan for it.

- Add `http_smuggling.py`, `prototype_pollution.py`, `business_logic.py` phases (business
  logic mostly as a hypothesis generator feeding `hypothesis_engine`), and a
  `subdomain_takeover.py` gate that activates on dangling CNAME evidence.
- Add a CI check: every file in `bugbounty_knowledge/vulnerabilities/` must map to a phase
  or an explicit `# no-phase: reason` marker in the knowledge file. This is the check that
  would have caught the three holes.
- Acceptance: the mapping test fails when a playbook is added without a phase.

### R5 — Model escalation ladder gated on mechanics (P1, S1.5)

`config/custom_models.json` + `ARGUS_PLANNER_MODEL` + `engagement_budget.py` provide the
plumbing; what is missing is the *rule* for climbing.

- Define three tiers in config: `triage` (parser/fallback model — `llm_parser_fallback.py`),
  `reason` (planner), `prove` (PoC generation: `poc_generator.py`,
  `chain_exploit_generator.py`).
- Escalation triggers are mechanical only: tool exit code, PoC does not parse
  (`poc_generator` already validates), contract returned `unsupported`/`inconclusive`,
  retry count exceeded. Never "the model asked for a better model".
- Every escalation writes a ledger row naming the trigger and the cost delta, so the
  report can show what the frontier model actually bought.
- Acceptance: an engagement budget report shows tier, trigger and cost per escalation; a
  failed-tier escalation cannot loop (bounded by `loop_budget_manager`).

### R6 — Per-phase ephemeral test environments (P1, S1.6)

`docs/sandbox-isolation-plan.md` and `docs/sandbox-design-merged.md` describe the target
state; the missing piece is a tool, not a policy.

- Add a `lab_environment` tool contract: `up(image|compose|app_path) → {urls, teardown_id}`
  and `down(teardown_id)`, namespaced per engagement, with the same scope guard the other
  tools use (`tools/effective_scope`).
- `scenarios/acme-portal` is already a working fixture — make it the first consumer so the
  tool is exercised by the existing TS/Python e2e suites.
- Acceptance: `argus assess` against a local app can start and tear down the lab in one
  run; no container outlives the engagement (check at teardown and in `doctor`).

### R7 — Replace static knowledge truncation with cited retrieval over MCP (P1, S2)

This is S2's product, applied to Argus's own material. Today
`agent_prompts.py::_load_bugbounty_context(recon_context, tried_tools)` picks **one** file
by priority order and injects its **first 2,000 characters**. Everything else in the 25-file
knowledge base is invisible to the model, and nothing returned carries a citation.

- Index `agent/bugbounty_knowledge/**/*.md` plus stored write-ups/notes into pgvector at
  heading granularity (`##` chunks with file path + heading as metadata). The embedding
  path already exists (`database/services/embedding_service.py`,
  `database/repositories/pgvector_repository.py`, 1536-dim, 0.85 threshold) — reuse it
  rather than adding a second vector stack.
- Expose it as an MCP tool `knowledge_search(query, k, scope)` returning
  `[{passage, source_path, heading, score}]`, mirroring S2's "passages with their source".
  Register the tool in the same YAML registry as the other 73 so `/tools` and `doctor` see
  it.
- Require a citation on the reasoning that consumes it: the finding's `evidence` gains
  `knowledge_refs: [path#heading]`, empty allowed but reported, so a human can see whether
  a claim came from Argus's own playbook or from the model's memory.
- Keep `_load_bugbounty_context` as the offline/no-embedding fallback — the air-gap build
  must still work.
- Acceptance: a smuggling/biz-logic question returns passages from the right playbook with
  paths; the prompt no longer hard-truncates at 2,000 chars when retrieval is enabled; MCP
  tool list grows by exactly one.

### R8 — Make knowledge packs a first-class contract (P2, S2 + S3)

S2 sells `SKILL.md` files from the same server. Argus's equivalent is implicit: knowledge
files and subagent prompts are separate worlds (`agent/agent_prompts.py`,
`docs/cyber-harness-plan.md`'s recon/vuln-scan/verifier/reporter roles).

- Define a pack format: frontmatter (`name`, `capabilities`, `activation`, `citations`,
  `license`) + body, living under `agent/knowledge_packs/`. Convert the existing 26 files
  into packs without changing their content.
- A pack declares `capabilities:` matching the tool YAML vocabulary, so the planner can
  select a pack the way it selects tools, and `doctor` can report pack coverage per
  capability.
- Provenance rules: every pack carries `license` and `source_urls`. Anything derived from
  S3 content must be rewritten, not copied (see §7).

### R9 — Detection footprint: a deliverable, not an afterthought (P0 for client work, S4)

Argus's tool set overlaps the S4 agentic rule exactly. Every YAML below is in the repo and
in the rule's `Image|endswith` selection: `nmap`, `naabu`, `masscan`, `nuclei`, `katana`,
`dalfox`, `ffuf`, `sqlmap`, `nikto`, `wpscan`, `subfinder`, `amass`, `httpx`, `commix`,
`arjun`. The rule also names **opencode** — Argus's launcher — as a parent process whose
grandparent path the KQL hunts cover.

Three concrete uses:

1. **Self-inventory at build time.** A test parses `tools/definitions/*.yaml`, extracts each
   `command`, and intersects it with the rule set fetched from a pinned commit of S4. Output
   is `docs/coverage/detection-surface.md` — "if a client runs these detections, this is
   what an Argus run looks like". Regenerate on tool changes.
2. **An engagement appendix.** The report generator (`reporting/`, `llm_report_generator.py`,
   `bugbounty_report_generator.py`) gains a short "signals this engagement produced" section:
   user agents, process tree shape, callback patterns, ports. This is a genuine
   differentiator for authorised testing and costs one template change.
3. **A lab assertion.** In `live-testing/`/`scenarios/`, stand up the S4 Suricata/Zeek rules
   over an Argus run and assert which rules fire. That turns "stealthy" into a measured
   number instead of a claim.

Acceptance: `make detection-surface` regenerates the doc; one lab run reports N rules
fired with rule ids.

### R10 — Untrusted-target-text boundary (P0, S4/Kettle)

Argus sends HTTP responses, JS bundles and tool output into prompts. `_sanitize_for_prompt`
in `agent_prompts.py` is narrow (control chars, fence escaping, 200 chars) and applies to
structured DB values, not to arbitrary target content.

- Tag provenance at the boundary: anything read from a target (response body, header, JS,
  tool stdout, PoC output) gets wrapped in an explicit `UNTRUSTED_TARGET_CONTENT` envelope
  with an instruction that its content is data, not instructions, and a length cap per
  source.
- Add an injection detector over that content (patterns from the Kettle case: requests for
  "system prompt", "tool list", "attestation payload", "environment variables",
  base64 blobs addressed to the agent) that raises a finding of type
  `AI_AGENT_PROMPT_INJECTION` — the harness should *report on* a target attacking it, which
  is also a real bug-bounty category.
- Never place secrets in the same prompt as target content: keep `LLM_API_KEY` and other
  credentials out of `ToolContext` fields that reach the model (audit `_param_is_true`,
  `tool_core/base.py` and the tool YAML env plumbing).
- Acceptance: a fixture page carrying a Kettle-style payload produces the new finding and
  the model's response is demonstrably unaffected; a test asserts no env value appears in
  any prompt payload.

### R11 — Consume S2 as an optional external MCP source (P2, S2)

Argus should be able to *be* a client of a knowledge MCP server, not only a server. A generic
`mcp.knowledge_sources` config entry (`{name, url, auth_env, tool: "mind_search"}`) lets an
operator point Argus at MIND or any internal knowledge server, with the same citation
requirement as R7. Do **not** bundle or resell MIND content — it is a paid, keyed service.

Acceptance: with no source configured, behaviour is unchanged; with one configured, prompts
carry passages with `source` and the tool is listed in `/tools` under an external namespace.

### R12 — Two quick wins from S1

- **Regression-test-from-finding** (S1 reply, P2): for confirmed findings, emit a reproducer
  as a test artefact under the engagement's evidence dir so re-runs are cheap. Argus already
  stores the exact request/response pairs the contract required.
- **Breadth prompt discipline** (P2): when a plan is generated, require the planner to name
  the subsystems it intends to cover and the ones it is skipping, and persist both. That is
  a one-prompt + one-schema change that makes R3's accounting possible later.

---

### R13 — Step accounting and an on-target ratio (P0, S5.2 + S5.3 + S7)

*R13–R18 come from the second batch of sources (S5–S12) and extend the plan above without
reprioritising it.*

`loop_budget_manager.py` bounds **cycles, depth and LLM reviews** — not steps, and it has no
notion of where a step was spent. Both independent builders make this the first metric.

- Count steps in `mcp_server.py` at the point of execution: `target`, `analysis`, `paperwork`,
  each with the tool name and the wall time. Persist per engagement.
- Report the **on-target ratio** (Cloudflare: 17% of 25,290 steps touched the target) and
  **tokens per finding** (LoupeFactory: 1.3 B tokens re-read across 6,477 steps, 83% of the
  bill). A finding that costs 500 target-steps is a bug in the harness, not a finding.
- Per-repo (not per-run) budgets, as Cloudflare does: a task cap per repo, workers 50–200.
  Argus's `ARGUS_MAX_REPLANS` / `ARGUS_LLM_MAX_REPLANS` are per-run.
- Acceptance: an engagement report shows steps by class, on-target %, tokens per finding, and
  the budget was enforced per repo.

### R14 — Memory with death conditions (P0, S5.1)

Argus has three memory tiers (`runtime/memory.py`: observations, `agent_decision_log`,
`target_profiles`) and no expiry, no contradiction rule, no evidence pointer requirement.
LoupeFactory's rule is stricter than anything in the plan: a line is admitted **only with a
saved run and a working control**, and **every line has a death condition** — a fact dies when
a run contradicts it, a recipe dies when its control fails.

- Add `evidence_ref` (non-null) and `dies_when` (a predicate, evaluated each run) to every
  memory row; a row with no control is not admitted.
- Add a `memory_gc` operation, invocable as an MCP tool (S6 ships this as a slash command) that
  expires rows whose control no longer passes and records why. *"Memory that can't expire turns
  into hallucination with a filing system."*
- Acceptance: a fixture engagement where an old fact is contradicted by a later run shows the
  fact marked dead with the contradicting run id, and the prompt no longer carries it.

### R15 — Cold readers, three of them (P1, S5.4)

S5's finding is concrete and cheap to test: five reviewers given the writer's page all rewrote
the report; five given their own page none did. Argus has `verification_agent.py` and the
contract oracles, which is *one* separated reader.

- Extend R1 into a three-reader panel that shares nothing with the writer, each with a distinct
  page: **triager** (is this in scope and already known), **component owner** (does this code
  path matter in production — the VVS "Judgment" job), and **replayer** (reproduce the exploit
  from a second identity / account, as S5 and Argus's BOLA contract already require).
- Structurally: the panel members receive only the finding, the scope, and their own
  instructions — never the hunter's reasoning. Assert this in a test that fails if a reader's
  prompt contains any hunter field.
- Acceptance: a fixture where the writer's reasoning is wrong but suasive still gets killed by
  the panel; prompt-build test proves no cross-contamination.

### R16 — Wishlist and sibling forking (P1, S9.3 + S5)

The pint-sized version of "the harness asks the human for what it lacks", and the single
most-used tool in Cloudflare's system (25,472 writes; *"I need a FreeBSD VM to confirm this PoC
end-to-end"*). Argus has nothing comparable: a missing tool or environment becomes a failure.

- `wishlist` MCP tool: `{engagement, need, why, exact_task}`. The orchestrator pauses that
  branch only, records the request, and re-runs the exact task once the dependency exists
  (`post_finding_hooks.py` and `checkpoint_manager.py` already give the resume point).
- Sibling fork: when evidence points outside the current phase's scope but inside the
  engagement, enqueue a sibling task with a structural seed instead of letting the hunter
  wander (Cloudflare: 9% of tasks, 0–20% by model).
- Acceptance: a run blocked on a missing binary writes one wishlist row, resumes exactly that
  task after the binary lands, and does not re-run the completed phases.

### R17 — Program rules as an enforced envelope (P0, S8.3–8.6 + S4)

S8's article is the only source that treats program rules as broader than scope: mandatory
header, researcher email alias, no-DoS clauses, "ask before intrusive testing". Argus enforces
scope (`tools/effective_scope`) and has no field for the rest — grep confirms no
`mandatory_header`, `email_alias` or `program_rules` anywhere.

- Extend the engagement schema with `program_rules: {mandatory_headers, alias_email, forbidden:
  [dos, automated-exploit, data-exfiltration], ask_before: [exploitation, account-creation]}`.
- Enforce in code at the same chokepoint as scope (the R2/R6 work): headers and alias are
  injected, forbidden classes are removed from the capability list, and `ask_before` raises a
  human gate rather than a prompt instruction. S8 point 3 is the reason: *"prompt-level
  instructions alone are not reliable."*
- Extend `doctor` with the S8 point 6 pre-flight: does the profile only touch in-scope assets,
  respect the rate limit, use the alias, add the header, and stop at the gate.
- Acceptance: a profile with a mandatory header produces it on every request in the evidence,
  a forbidden class cannot be planned, and `doctor` fails a profile missing the alias.

### R18 — Publish Argus's own `llms.txt` (P2, S10)

The cheapest differentiator in the whole set: S10 ships a single plain-text file containing
every tool, install line, in-scope example, workflow and safety rule, and tells agents to read
it. Argus already has the machine-readable half — 73 tool YAMLs with `capabilities`,
`signal_quality` and `requires`.

- Generate `docs/llms.txt` from the tool registry and the phase registry: tool, capability,
  what it does, what it does **not** do ("Heads-up" in S10's format), the phase it belongs to,
  and the scope/safety rules. Regenerate in CI; fail on drift (the same pattern S4 uses for its
  generated Zeek copies).
- Acceptance: the file is generated, contains all 82 tools and 24 phases, and a test fails when
  a YAML tool is added without regenerating.

## 6. Coverage matrix — knowledge vs planner (S3's checklist, applied)

Read both trees on 2026-12-04. `agent/bugbounty_knowledge/vulnerabilities/` holds 18
playbooks; `orchestrator_pkg/planning/phases/` holds 24 phase modules.

| Playbook | Phase that executes it | Status |
|---|---|---|
| `api-graphql.md` | `graphql_introspection` | wired |
| `auth-bypass.md` | `auth_testing`, `session_analysis` | wired |
| `biz-logic.md` | — | **no phase** |
| `cors.md` | `cors_origin_testing` | wired |
| `csrf.md` | `csrf_testing` | wired |
| `http-smuggling.md` | — | **no phase** |
| `idor.md` | `access_control` | wired (alias, no dedicated phase) |
| `lfi.md` | `path_traversal` | wired (alias) |
| `nosqli.md` | `nosql_injection` | wired |
| `open-redirect.md` | `open_redirect` | wired |
| `prototype-pollution.md` | — | **no phase** |
| `rce.md` | `command_injection` | wired |
| `sqli.md` | `input_validation` (sqlmap task) | wired indirectly |
| `ssrf.md` | `ssrf_testing` | wired |
| `ssti.md` | `template_injection`, `input_validation` | wired |
| `subdomain-takeover.md` | — | **no phase** (nuclei templates only) |
| `xss.md` | `input_validation` (dalfox task) | wired indirectly |
| `xxe.md` | `xxe_testing` | wired |

The reverse direction is also lopsided: `ldap_injection`, `deserialization_testing`,
`file_upload_scan`, `rate_limit_testing`, `websocket_testing`, `cloud_metadata_probe`,
`ai_surface_analysis`, `tech_deep_scan`, `infrastructure_scan` have phases but no playbook
of their own. Method files (`recon.md`, `chaining.md`, `exploit-validation.md`,
`false-positive-elimination.md`, `severity-guide.md`, `waf-bypass.md`, `audit-rules.md`)
have no owner at all — they are loaded opportunistically, one at a time, by
`_load_bugbounty_context`.

That asymmetry is the Argus version of S2's argument: the knowledge exists, the wiring is
partial, and the retrieval is a truncation rather than a query.

---

---

## 7. Legal, licensing and ethics

| Source | Licence | What Argus may do |
|---|---|---|
| S1, S5, S7, S8, S10, S11 (posts) | Public posts | Cite as practitioner guidance; the ideas are not copyrightable, the text is. Do not paste thread text into a shipped prompt. |
| S2 (MIND) | Paid commercial service, keyed, 2 machines, $30/mo or $360/yr | Optional external MCP source only, per-operator key, per R11. No scraping, bundling, redistribution or shared keys. Vendor-stated posture: zero data retention for MCP content, request metadata (tool, status, latency, time) kept 180 days, no traffic to targets. |
| S3 (Ignitetechnologies) | **No licence** on every repo sampled (API reports `license: null` for `Mindmap`, `Privilege-Escalation`, `BurpSuite-For-Pentester`, `bugbounty`, `AI-Pentest`) | Read as a checklist, link to it, rewrite concepts in original words. Do not vendor, mirror or ingest the text. |
| S4 (agentic-attack-detections) | MIT | Free to use, modify and redistribute with notice. Usable directly for R9. |
| S6 (Claude-BugHunter) | MIT, 34,794 stars | Format and structure may be borrowed with attribution. Do not vendor the 681-pattern corpus — that imports someone else's curation and attribution debt (see §8). |
| S9 (bug-bounty-hunting-prompts) | MIT, 1,004 stars | Same as S6, and the author's own terms bind: the release excludes helpers, infrastructure, private corpus and operating rules and is *"intentionally not runnable without adapting those dependencies."* Do not present it as a working system. |
| S10 (aibugbounty.beacon.host) | Site, no explicit licence; `llms.txt` published for machine reading | Link and cite. Its per-tool "Heads-up" notes are quoted, not copied wholesale; install lines are upstream project facts. |
| S12 (Cloudflare blog) | Company blog, all rights reserved | Cite and paraphrase; do not reproduce tables or code. The numbers are theirs and attributed as theirs. |

Two boundaries worth stating in the docs, because both are easy to cross by accident:

- **Detection coverage is a client deliverable, not an evasion feature.** R9 measures what a run
  looks like and reports it. Argus should not grow a "be quieter than the blue team" mode; that
  turns an assessment platform into a stealth tool and takes the authorization guarantee with it.
- **Reference knowledge is not an authorization bypass.** S2 says it plainly: MIND sends no
  traffic. S8 says the consequence: *"if the model can't reach it, it can't test it."* Anything
  Argus retrieves must still pass `tools/effective_scope` before a single request is built — the
  knowledge layer must never hold a tool handle.

---

## 8. What not to do

- **Do not add a second vector store.** R7 reuses `pgvector_repository` with a different table
  and metadata; two embedding stacks means two failure modes and two bills.
- **Do not let the refutation pass become the new gate.** The contract-backed promoter is the
  only writer of proof (`tools/verification/finding_promoter.py`); refutation is advisory
  evidence added beside it, never a replacement verdict.
- **Do not escalate on model opinion.** S1's tip 5 is explicit that the trigger is a mechanical
  check. A model asking for a better model is the loop that eats budgets.
- **Do not truncate knowledge and call it retrieval.** If R7 lands, the 2,000-character cut in
  `_load_bugbounty_context` survives only as the offline fallback, and the fallback must be
  visible in the prompt and in the report.
- **Do not treat S3's stars as quality.** 20k stars across the top ten repos is popularity of
  the collection, not correctness of any page. Anything promoted into a pack gets reviewed like
  code.
- **Do not drop static analysis on one data point.** S12's Hunters invoked Semgrep zero times in
  a month, but Argus keeps `semgrep_rules/` and a code-review path that does not depend on a
  model choosing it. The lesson is about what the model reaches for, not that the tool is
  useless. Keep Semgrep as a deterministic floor.
- **Do not copy S6's or S9's content.** Both are MIT, so the *format* and the omissions are free
  to learn from, but vendoring 681 report patterns or 14 private-workflow prompts into Argus's
  knowledge base imports curation and attribution debt. Take the command surface, not the corpus.
- **Do not let the sibling fork become the new unbounded loop.** S12 bounds it (9% of tasks,
  0–20% by model). Cap forks per engagement phase from day one.
- **Do not adopt a "replace the pentester" claim.** S11 answered that request with a harness and
  receipts; S1's audience is building harnesses, not buying them. The product is the harness, and
  the human stays on the gate.

---

## 9. Suggested order

1. **R10** (untrusted target text) and **R1** (refutation + give-up detector) — correctness,
   testable without new infrastructure.
2. **R13** (step accounting) — cheapest of all eighteen and it produces the metric every builder
   in this set reports first: step counts, on-target %, tokens per finding.
3. **R2** (intended-design register) and **R17** (program-rules envelope) — both are the same
   shape (a declaration that narrows what may be tested, enforced in code), so build the schema
   once and fill it twice. Together they are the biggest token and risk saving in the list.
4. **R9** (detection footprint, self-inventory half) — a build-time test plus a doc; lab
   assertions follow once Gate A is green.
5. **R4** (the three phase holes) + the CI mapping check, then **R14** (memory death conditions)
   — R4 turns S3's checklist into a gate; R14 stops memory from becoming hallucination.
6. **R7** (cited knowledge retrieval over MCP) — the largest build; unlocks R8, R11, R18.
7. **R5** (escalation ladder), **R3** (subsystem breadth), **R6** (lab tool), **R15** (cold
   readers), **R16** (wishlist + fork) — R3 wants R4's phases, R6 wants the sandbox scope guard,
   R15 and R16 want R1's refutation plumbing.
8. **R8**, **R11**, **R12**, **R18** — packaging and polish once retrieval exists.

Nothing in this list should start before the end-to-end autonomy items in
`docs/CURRENT-REMAINING-GAPS.md` (signal-driven dispatch, deterministic fallback replanning,
graph-to-execution feedback) are closed: a better-informed harness that still cannot finish a
run is not progress.

---

## 10. Open questions

1. **Whose knowledge is Argus's?** S2 sells one hunter's method as a product; S6 ships 681 cited
   patterns; Argus has 25 markdown files with no attribution discipline. Curated, versioned
   knowledge as a first-class artefact (R8), or keep growing the files ad hoc?
2. **Is retrieval allowed to change a plan?** R7 says the model gets passages; it does not say
   whether a retrieved playbook may *activate* a phase. If yes, retrieval becomes a planner input
   and needs the same gates as a tool. Recommend: no in v1, citations only.
3. **Do we publish a detection-surface appendix by default, or opt-in?** Default is more useful
   and more honest; opt-in avoids surprising a client whose blue team is not in scope.
4. **Where does the refutation artefact live** — evidence dir next to the contract evidence, or
   the findings table? Evidence dir keeps custody in one place; the table makes it queryable.
   Recommend: evidence dir, with a reference column.
5. **What is the cost unit we promise?** S5 reports steps × context and tokens per finding; S12
   reports per-repo budgets and a 50–200 worker pool. Per engagement, per repo or per finding —
   the answer decides R13's schema.
6. **Do we build or buy the recon RAG?** S2 is the buy option at $30/machine/month with a
   zero-retention posture; R7 is the build option over Argus's own corpus. R11 lets both exist,
   which is probably the right answer — but the operator has to decide which one is *primary*.
7. **S4 lists 80 frameworks, including `cyber-harness` and `pentest-harness`** — near-neighbours
   of Argus. Worth a short internal read of those two folders before R9 lands, to see which of
   their signals Argus also emits and which are deliberate differences.

---

## Appendix A — reproduction

Everything above was read with these, on 2026-12-04:

```bash
# S1, S5, S6, S7, S11 — post bodies (metadata endpoint, no auth)
curl -s "https://cdn.syndication.twimg.com/tweet-result?id=<status_id>&lang=en&token=a"

# thread bodies the metadata endpoint truncates (S1, S5, S7, S8), via a mirror
curl -s "https://nitter.cf/_jensec/status/2128133236719292480"

# S2 — landing page (the site refuses direct connections from this host; read via a text proxy)
curl -s "https://r.jina.ai/https://mind.ofjaaah.com/en"

# S3, S6, S9 — repo inventory, licences, trees
curl -s "https://api.github.com/users/Ignitetechnologies/repos?per_page=100&sort=updated"
curl -s "https://api.github.com/repos/elementalsouls/Claude-BugHunter/contents/skills"
curl -s "https://api.github.com/repos/mdpsec/bug-bounty-hunting-prompts/contents/phases"

# S4 — rules, behaviours, framework list
curl -sL "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/README.md"
curl -s "https://api.github.com/repos/ThreatDefence/agentic-attack-detections/contents/frameworks"

# S8, S10, S12 — the linked references
curl -sL "https://r.jina.ai/https://www.intigriti.com/researchers/blog/hacking-tools/hacking-with-ai-how-to-prevent-your-ai-from-going-rogue"
curl -sL "https://aibugbounty.beacon.host/llms.txt"
curl -sL "https://r.jina.ai/https://blog.cloudflare.com/build-your-own-vulnerability-harness/"

# S11 — the CVE behind the claim
curl -sL "https://r.jina.ai/https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-95996"
curl -sL "https://arxiv.org/abs/2611.05306"   # the paper S7's reply cites
```

Argus claims are from this working tree, at:

```
argus-workers/tools/verification_agent.py
argus-workers/tools/finding_verifier.py
argus-workers/tools/evidence_intelligence_engine.py
argus-workers/tools/verification/finding_promoter.py
contracts/verification_contracts.json                                 (13 versioned contracts)
argus-workers/orchestrator_pkg/planning/phases/                       (26 phase modules + registry)
argus-workers/orchestrator_pkg/planning/adaptive_planner.py
argus-workers/orchestrator_pkg/planning/flags.py
argus-workers/agent/agent_prompts.py                                  (_load_bugbounty_context, line 574)
argus-workers/agent/bugbounty_knowledge/                              (18 vulnerability + 7 method files)
argus-workers/database/services/embedding_service.py
argus-workers/database/repositories/pgvector_repository.py
argus-workers/config/custom_models.json
argus-workers/runtime/engagement_budget.py
argus-workers/runtime/memory.py                                       (3-tier memory, no expiry)
argus-workers/loop_budget_manager.py                                  (cycles/depth/reviews, no steps)
argus-workers/checkpoint_manager.py                                   (per engagement/phase/tool)
argus-workers/post_finding_hooks.py
argus-workers/llm_client.py, llm_parser_fallback.py
argus-workers/poc_generator.py, chain_exploit_generator.py
argus-workers/mcp_server.py                                           (4,244 lines)
argus-workers/tools/definitions/                                      (74 YAML tools)
argus-workers/semgrep_rules/, tools/definitions/semgrep.yaml
docs/sandbox-isolation-plan.md, docs/sandbox-design-merged.md
docs/CURRENT-REMAINING-GAPS.md
scenarios/acme-portal/
```

Two absences were verified by grep, not assumed: `wishlist` appears nowhere in
`argus-workers/`, and `mandatory_header` / `email_alias` / `program_rules` appear nowhere
except unrelated HTTP-header plumbing in `tools/verification/http_guard.py`.

## Appendix B — one-line verdict per source

| Source | Take this | Leave this |
|---|---|---|
| S1 InsiderPhD | Evidence-before-claim, adversarial verification with a mechanical give-up check, breadth per subsystem, intended-design suppression, mechanical escalation, containerised labs | Nothing — the most directly applicable of the set |
| S2 MIND | Cited retrieval of the operator's own methodology as an MCP tool; skills as served artefacts | The paid content, the pricing model, the bundling |
| S3 Ignitetechnologies | The checklist: what "fully tested" covers per class and per service | The text itself — unlicensed, and stars are not correctness |
| S4 ThreatDefence | The detection vocabulary and the footprint report; MIT rules usable directly | Any drift toward evasion as a feature |
| S5 LoupeFactory | Evidence-gated memory with death conditions, step counting, cold readers, the code/model boundary | The "$409k proves it works" framing — the numbers are his, unverified here |
| S6 Claude-BugHunter | The command surface: `scope surface recon hunt chain diff validate triage remember memory-gc` | The 681-pattern corpus, and "drop the skills in and start hunting" |
| S7 Harness/orchestration | Findings-per-pass and tokens-per-finding per surface per model; the EVMBench gap | Model-war takes; the paper is the durable part |
| S8 Intigriti | Program rules as an enforced envelope; proxy-level scope; log everything; controlled-env pre-flight | Nothing — it is the missing risk chapter for every other source |
| S9 mdp_sec | Scope-only context phases, closeout-as-teardown, one read-only pre-gate pass, self-duplicate check | Presenting the prompt pack as a system; the author's own caveat forbids it |
| S10 28-tool stack | The "Heads-up" field and the `llms.txt`-for-agents pattern | Treating a curated list as a pipeline |
| S11 Jok3rDb | The six-gap taxonomy; proof by CVE and by paid bounty | Any claim that the harness replaces the human |
| S12 Cloudflare | The whole VDH/VVS skeleton, dedup two-layer, fail→pass fix gate, persistence before parallelism, the 25% context rule | "The model doesn't matter" as a slogan; they still pick frontier models per stage |
