---
name: osint-recon
description: "Use when you need what is already known about a target without touching it, or when scoping an engagement and looking for client assets that were not listed. Queries Shodan via f0-osint, plus passive subdomain, breach-corpus, and people sources. Requires third_party_osint in scope.yaml."
version: "1.1.0"
license: Apache-2.0
metadata:
  category: recon
  phase: "Pre-engagement"
  gated: false
  key_tools: "Shodan (via f0-osint), subfinder, theHarvester, crt.sh, breach-data lookups"
---

# OSINT Recon

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

> **Runtime: portable (agentskills.io).** Prefer the f0_pentest MCP tool servers when wired — `f0-recon` (nmap/httpx/subfinder), `f0-web` (nuclei/surface), `f0-ad-enum` (netexec reads), `f0-entra` (Entra ID reads), `f0-report` (findings store, CVSS, reporting); fall back to the documented CLI commands when MCP is unavailable. `<active-engagement>` is the engagement folder recorded in `~/.f0pentest/engagements/active` (or `~/.claude/engagements/active`). Active scope: `<active-engagement>/scope.yaml`. Write outputs to the engagement's numbered subfolders. Discipline for small local models: one tool at a time, never fabricate IDs or output, relay posture findings instead of retrying.

## MCP Tools

When the f0_pentest MCP servers are wired, prefer these tools for this skill's work (fall back to the CLI commands below when unwired):

- `lookup_host` (f0-osint)
- `discover_by_org` (f0-osint)
- `discover_by_domain` (f0-osint)
- `parse_osint_report` (f0-osint)
- `enumerate_subdomains` (f0-recon)
- `resolve_dns` (f0-recon)


PRE-ENGAGEMENT phase. Learn about in-scope targets from what third parties already
observed — external surface, breach-corpus exposure, people/emails, and technology
hints — **without sending traffic to target production systems**. Feeds
`web-recon-surface` (targets) and `ad-initial-access` (user/email lists).

**This work discloses.** Every `f0-osint` call tells Shodan — a commercial service
that logs queries against your API key — which IP, organisation, or domain you are
interested in. The results are public data; the query is not. The operator enabled
`third_party_osint` in `<active-engagement>/scope.yaml` deliberately, and it is off by default. If it
is disabled, stop and tell the operator; do not look for another route.

## When to Use

- Before active recon, once `engagement-scope` is loaded.
- When asked what is already known about a host **without touching it**.
- When scoping an engagement and looking for client assets that were not listed.
- When asked to "footprint the org", "any breached creds for them", or "find employees / emails / subdomains".

## Quick Reference

| Tool / source                 | Role |
| ----------------------------- | ---- |
| `lookup_host` (f0-osint)      | what Shodan already saw on one in-scope IP — ports, services, CVEs; sends the host nothing |
| `discover_by_org` (f0-osint)  | hosts Shodan attributes to an organisation; costs 1 query credit |
| `discover_by_domain` (f0-osint) | hosts Shodan associates with a domain; costs 1 query credit |
| `parse_osint_report` (f0-osint) | re-read a saved Shodan result; costs no credits |
| `subfinder` / `amass` (passive) | subdomains from passive sources |
| `theHarvester`                | emails, names, hosts from public sources |
| crt.sh / certificate transparency | hostnames from issued certs |
| whois / ASN lookups           | org and netblock footprint |
| breach-corpus lookups         | exposure of in-scope domains (counts/metadata) |
| public repo / dork search     | leaked secrets or config for in-scope assets |

## Procedure

1. **Scope first.** Confirm the organization and domains are in scope
   (`--action passive_recon`), and that `third_party_osint` is enabled in
   `<active-engagement>/scope.yaml` before any `f0-osint` call. Even passive OSINT targets only
   authorized organizations, and every Shodan query sends the client's identifiers
   to a third party that logs them.
2. **Enrich a known host.** Call `lookup_host` with an in-scope IP and the `cred_ref`
   naming the Shodan credential. Findings are what Shodan saw, not what is true now —
   confirm with an active scan before reporting.
3. **Find unlisted assets.** Call `discover_by_org` with the client's organisation
   name, or `discover_by_domain` with their domain. Each costs one query credit.
4. **Read the labels.** Hosts marked `[OUT OF SCOPE]` are **not** authorised. Do not
   scan them, do not pass them to another tool. Report them to the operator so they
   can add them to `<active-engagement>/scope.yaml` or exclude them.
5. **Re-triage with `parse_osint_report`** rather than re-running a discovery — it
   reads the saved result and costs no credits.
6. **Surface.** Passive subdomain discovery, certificate transparency, and ASN/whois
   for the org footprint.
7. **People.** Use `theHarvester`/public sources to learn the email format and names —
   for later in-scope spray lists only.
8. **Exposure.** Check in-scope domains against known-breach corpora. Record exposure
   as counts/metadata; do **not** collect, store, or redistribute third parties'
   plaintext credentials.
9. **Leaks.** Search public repos/dorks for in-scope secrets or config. Report the
   exposure; don't exfiltrate beyond evidence that it exists.
10. **Output.** An OSINT brief feeding `web-recon-surface` and `ad-initial-access`.
    Write it to `<active-engagement>`.

## Pitfalls

- **Passive is not unscoped.** OSINT on unrelated third parties (vendors, individuals) is out of bounds — stay on authorized orgs.
- **A discovered host is not an authorized host.** `[OUT OF SCOPE]` means this engagement does not cover it. Putting it in scope is the operator's decision, never yours.
- **Breach data is sensitive PII.** Record exposure metadata only; never hoard or share recovered credentials.
- **"Passive" sources that aren't.** Some lookups actually touch the target — keep active fingerprinting in `web-recon-surface`, not here.
- **Stale data.** Shodan reports its last observation, not the current state; public sources lag. Validate before relying on them.
- **Credits are finite.** Re-running a discovery to re-read the same answer burns a credit; `parse_osint_report` does not.

## Verification

- An OSINT brief exists, covering only in-scope organizations.
- Every out-of-scope host discovered is reported to the operator and left untouched.
- Exposure is recorded as metadata; no third-party plaintext credentials are stored.
