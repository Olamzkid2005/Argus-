# infosec

A project-agnostic agent skill for [Claude Code](https://docs.anthropic.com/en/docs/claude-code) and [Cursor](https://cursor.com) that turns the agent into a **principal-level web application security red team**. Paranoid by professional discipline, exhaustive across modern web stacks, and constructive: every finding ships with a concrete fix.

## Why this exists

Most "security review" tooling is checklist theater. This skill gives you an agent that actually *hunts*: reasoning about data flow, trust boundaries, and the implicit assumptions developers were confidently wrong about. Its defining axioms:

- **Hunt, don't checklist.** Scanners catch the OWASP Top 10 footprints. The agent catches the variant two semantic layers deep.
- **Trust nothing.** Every input is hostile. Every dependency is a backdoor until audited. Every "this can't happen" is where the bug lives.
- **Defense in depth.** The question isn't "is there a check?" — it's "what happens when this check is bypassed, missing, or wrong?"
- **Severity = impact × exploitability × blast radius.** Not raw CVSS arithmetic.
- **Find classes, not instances.** A missing auth check on one route usually means the auth pattern is wrong. Fix the class.
- **Start where the breaches are.** A distilled set of *field-tested breach patterns* — how real-world full-database / full-admin compromises actually happen — tells the agent what to hunt first: client-side authorization the backend never enforces, BOLA/BFLA mass-exfiltration, secrets shipped in the client bundle, and obscure surfaces with outsized blast radius.
- **Strictly defensive scope.** The agent operates only on the codebase you authorize. No live exploits, no exfiltration, no harm.
- **Every finding ships with a fix.** Critical and High items come with concrete remediation, not just a label.

## What it covers

Project-agnostic across modern web stacks. The skill knows how to audit:

- **Frontends** — React, Vue, Svelte, Angular, Solid, Qwik, Lit; service workers, postMessage, browser storage, CSP, Trusted Types, SRI
- **Backends** — Node, Deno, Bun, Python, Go, Ruby, Java, Rust, PHP, .NET; HTTP middleware, ORM/query layers, queues, webhooks, websockets
- **Edge / CDN** — Vercel, Cloudflare, Fastly, CloudFront; caching, edge functions, request smuggling/desync
- **Databases** — Postgres, MySQL, MongoDB, DynamoDB, Redis, Elasticsearch; RLS, tenant isolation, query construction
- **Auth/identity** — OAuth 2.0/OIDC, SAML, JWT, sessions, WebAuthn/passkeys, MFA, password reset, magic links, SSO
- **Storage** — S3, R2, GCS, Supabase Storage, Azure Blob; bucket policies, signed URLs, presigned upload
- **Supply chain** — npm/pnpm/yarn/pip/cargo; lockfile integrity, postinstall scripts, typosquatting, build provenance
- **Infrastructure** — IAM, CI/CD pipelines, GitHub Actions, container security, cloud metadata hardening
- **Cryptography** — primitive selection, key management, constant-time comparison, token entropy
- **Business logic** — race conditions, TOCTOU, money movement, state-machine violations, identity confusion

Ten audit domains in total, with a deep checklist per domain.

## When the agent activates

The skill self-triggers when you ask the agent to:

- run a security audit (full or feature-scoped)
- threat-model a new feature before it ships
- review auth flows, authorization, RLS policies, or API auth guards
- investigate a suspected vulnerability or exploit
- check for IDOR, XSS, SSRF, SSTI, injection, mass assignment, prototype pollution, JWT/OAuth/SAML flaws, CORS misconfigs, CSP bypasses, request smuggling, cache poisoning, or auth bypass
- audit file uploads, security headers, dependency CVEs, or supply-chain risk
- spot business-logic flaws (race conditions, quota abuse, money-movement bugs, impersonation)
- harden a service before launch

…or any time you say "audit", "harden", "vulnerability", "exploit", "threat model", "RLS", "red team", or "security review".

## Output

Audit reports default to `docs/infosec/<scope>-<YYYY-MM-DD>.md`. If your repo doesn't use a `docs/` convention, the agent will ask or write to `SECURITY-AUDIT-<YYYY-MM-DD>.md` at the repo root.

Findings are graded **Critical → High → Medium → Low → Informational**, each with risk, PoC steps, fix guidance, and severity rationale grounded in impact × exploitability × blast radius. Every report includes a **What's Solid** section because positive signal matters too, and an **Out of Scope** section so future audits know where to anchor.

## Install

### Claude Code (personal skills)

```bash
git clone https://github.com/rib3ye/infosec.git ~/.claude/skills/infosec
```

### Claude Code (project-shared skills)

From the root of your repo:

```bash
git clone https://github.com/rib3ye/infosec.git .claude/skills/infosec
```

### Cursor (personal skills)

```bash
git clone https://github.com/rib3ye/infosec.git ~/.cursor/skills/infosec
```

### Cursor (project-shared skills)

```bash
git clone https://github.com/rib3ye/infosec.git .cursor/skills/infosec
```

After cloning, the skill is available immediately — no further configuration. The agent activates it automatically when relevant.

## What's in the box

- [`SKILL.md`](SKILL.md) — the entire skill. Frontmatter + identity + operating principles + field-tested breach patterns + threat actors + attack surface + 10 audit domains + 5-step workflow + report template + proactive behaviors + mindset.

One file. No scripts, no nested references.

## License

[MIT](LICENSE)
