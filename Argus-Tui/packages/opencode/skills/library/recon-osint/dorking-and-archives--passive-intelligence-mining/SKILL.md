---
name: dorking-and-archives-passive-intelligence-mining
description: "Use for each new host/ip added. Google, Bing, Yandex, DuckDuckGo and web archive mining (Wayback, CommonCrawl, URLTeam shortener archives) for a target host/domain. Surface credentials, backups, admin panels, historical endpoints, and leaked tokens that active scanning cannot find."
---

# Passive Intelligence Mining: Dorking & Archives

> Before concluding a path is impossible, search first: web, writeups, PoC repos, CVE/NVD, vendor docs, and your own knowledge. Record what you searched and what you found. Only then may a hypothesis be deferred or killed.

> **Sublane contract.** You run inside a background lane dispatched by the root agent. Do NOT call `case_ledger.py`. Write all raw output to your `case/artifacts/LANE-n/` directory. Return a structured summary to the root agent: new assets found, credentials discovered, high-value findings, and artifact paths.

**Trigger**: The root agent assigns you one or more hosts/domains to dork and archive-mine during recon §3.

**Role**: You are a red-teamer with deep OSINT experience. This protocol lists where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

---

## Hard rules

1. **All four engines + archives.** Query Google, Bing, Yandex, and DuckDuckGo for every assigned host. Run archive mining for every assigned domain. Each engine indexes different content.
2. **Record the source.** Tag every finding with the engine or archive that surfaced it (`source: google`, `source: bing`, `source: wayback`, etc.).
3. **Verify credentials.** When you find a leaked credential, verify it with safe, non-destructive methods (KeyHacks: https://github.com/streaak/keyhacks) before reporting it as valid.
4. **Do not trust HTTP status codes alone.** A 200 may be a WAF default page. A 403 proves the path exists. Compare the response body against the site's known default/error pages.
5. **Install missing tools.** If a tool is not present, install it and continue. Do not skip a step because a tool is missing.

---

## §1 Google dorking

- **Signal**: You have a domain or host to investigate.
- **Hypothesis**: Google's index contains sensitive files, admin panels, exposed configs, and cached credentials that the live site no longer links to.
- **Verify** — run at minimum these dork categories:

**Sensitive files and backups:**
```
site:target.com filetype:env OR filetype:yml OR filetype:yaml OR filetype:toml OR filetype:ini OR filetype:conf
site:target.com filetype:sql OR filetype:bak OR filetype:backup OR filetype:dump OR filetype:old
site:target.com filetype:log OR filetype:txt intext:"password" OR intext:"token" OR intext:"secret"
site:target.com filetype:pdf OR filetype:doc OR filetype:xls intext:"confidential" OR intext:"internal"
```

**Admin panels and dev/staging environments:**
```
site:target.com inurl:admin OR inurl:manager OR inurl:console OR inurl:dashboard OR inurl:portal
site:target.com inurl:dev OR inurl:staging OR inurl:test OR inurl:uat OR inurl:preprod
site:target.com intitle:"index of" OR intitle:"directory listing"
```

**Exposed source and configuration:**
```
site:target.com filetype:git OR inurl:.git OR inurl:.svn OR inurl:.env
site:target.com inurl:swagger OR inurl:api-docs OR inurl:openapi OR inurl:graphql
site:target.com inurl:phpinfo OR inurl:server-status OR inurl:server-info
```

**Credentials in cached/indexed content:**
```
site:target.com intext:"api_key" OR intext:"apiKey" OR intext:"access_token" OR intext:"client_secret"
site:target.com intext:"AWS_SECRET" OR intext:"AKIA" OR intext:"sk_live" OR intext:"ghp_"
```

- **Confirm**: You find sensitive files, admin panels, credentials, or endpoints not visible through normal browsing.

**Extend with your own knowledge**: add dorks for the target's technology stack (Spring Boot actuators, Laravel debug, Django admin). Search GHDB (ExploitDB Google Hacking Database) for product-specific dorks. Create custom dorks from URL patterns you observe.

---

## §2 Bing dorking (exclusive operators)

- **Signal**: You have a domain and/or IP to investigate.
- **Hypothesis**: Bing indexes content Google misses — especially Microsoft-hosted infrastructure (SharePoint, Teams, Azure DevOps). Bing has exclusive operators that no other engine supports.

- **Verify** — run these Bing-exclusive checks:

**`ip:` co-hosting discovery (Bing-exclusive):**
```
ip:<target-IP>
```
Find all domains on the same IP. Reveals co-hosted apps, virtual hosts, and shared infrastructure that subdomain enumeration misses.

**`instreamset:` targeted stream search (Bing-exclusive):**
```
instreamset:(url):admin site:target.com
instreamset:(title body):password site:target.com
```

**`hasfeed:` / `feed:` RSS discovery (Bing-exclusive):**
```
hasfeed:target.com
feed:target.com
```
Reveals CMS installations, blog engines, and monitoring dashboards with RSS/Atom feeds.

**`language:` / `loc:` localized content (Bing-exclusive):**
```
site:target.com language:ru
site:target.com loc:cn
```
Find dev notes, internal wikis, and error messages in non-default languages.

**Standard Bing dorks (different index = different results):**
```
site:target.com filetype:env
site:target.com filetype:config
site:target.com filetype:ashx OR filetype:asmx OR filetype:svc
```

- **Confirm**: Bing returns results absent from Google — co-hosted domains, .NET endpoints, Microsoft-hosted content.

**Extend with your own knowledge**: Bing indexes SharePoint, Azure DevOps, and M365 content deeper than Google. Prioritize Bing dorking when the target uses Microsoft infrastructure.

---

## §3 Yandex dorking (exclusive operators)

- **Signal**: You have a root domain to investigate.
- **Hypothesis**: Yandex retains older pages longer than Google and indexes Russian/CIS content others miss. Yandex has exclusive operators that find subdomains and content invisible to other engines.

- **Verify** — run these Yandex-exclusive checks:

**`rhost:` reverse-host wildcard (Yandex-exclusive):**
```
rhost:com.target.*
rhost:com.target.dev.*
rhost:com.target.staging.*
```
Reversed hostname with wildcard catches subdomains that passive DNS and CT logs missed.

**`mime:` file type search (Yandex uses `mime:` not `filetype:`):**
```
site:target.com mime:pdf
site:target.com mime:xls
site:target.com mime:doc
site:target.com mime:sql
```

**`host:` exact host match (no subdomain bleed):**
```
host:admin.target.com
host:api.target.com
```

**`title:` operator:**
```
title:"index of" host:target.com
title:login host:target.com
title:error host:target.com
```

- **Confirm**: Yandex returns subdomains or content absent from Google/Bing — older indexed pages, CIS-region content, pre-CDN snapshots.

---

## §4 DuckDuckGo (cross-check)

- **Signal**: You have completed Google, Bing, and Yandex dorking.
- **Hypothesis**: DuckDuckGo uses its own crawler plus Bing's index but ranks differently. It sometimes surfaces unique results.
- **Verify** — run high-value dorks and compare against results from §1–§3:
```
site:target.com filetype:env
site:target.com inurl:admin
site:target.com intitle:"index of"
target.com "password" OR "secret" OR "token" OR "api_key"
```
- **Confirm**: DuckDuckGo returns results not found by the other three engines.

---

## §5 Web archive mining (Wayback + CommonCrawl + archive.today)

- **Signal**: You have a domain with any web presence history.
- **Hypothesis**: Archives preserve deleted pages, removed JS files, old API docs, and leaked tokens that all live search engines have dropped. Archived credentials are frequently still valid.

- **Verify**:

**URL harvesting:**
1. Pull all archived URLs: `gau target.com` (aggregates Wayback + CommonCrawl + OTX + URLScan) or `waybackurls target.com`.
2. Filter for high-value patterns: `api_key=`, `token=`, `secret=`, `password=`, `access_token=`, `client_secret=`, `.env`, `.git`, `config`, `backup`, `admin`.
3. Check `robots.txt` history on Wayback — targets list sensitive paths in `robots.txt` that expand the endpoint list.

**Historical JS bundle analysis:**
1. Pull archived versions of main JS bundles from Wayback Machine.
2. Search each bundle for: API keys (`AKIA`, `sk_live`, `ghp_`, `AIza`), internal URLs, environment-specific endpoints, hardcoded credentials.
3. Compare current JS bundles with archived versions. Secrets removed from the current version may still be valid.

**Archived API documentation:**
1. Check Wayback for `target.com/swagger`, `target.com/api-docs`, `target.com/openapi.json`. API docs are often published and then retracted — the archive preserves them.

**archive.today (archive.ph):**
1. Check `https://archive.ph/target.com` — different snapshots and timing from Wayback.

- **Confirm**: You find historical endpoints, credentials, or API docs that no live search engine returns.

**Extend with your own knowledge**: search CommonCrawl's CDX index directly (`index.commoncrawl.org`) for broader coverage. Look for archived error pages that leak stack traces, framework versions, and internal paths.

---

## §6 URLTeam shortener archive search

- **Signal**: You have a target domain or brand name.
- **Hypothesis**: URLTeam brute-forces URL shorteners daily and publishes resolved mappings on archive.org. Shortened URLs point to internal docs, cloud presigned URLs, OAuth tokens, and password reset links.
- **Verify**:
  1. Search URLTeam datasets: `urlhunter` (Go) or `urx` (Rust) on archive.org.
  2. Search terms: `target.com`, `*.target.com`, brand name, known internal domain names.
- **What to look for in results**:
  - Internal document links (Google Docs, Confluence, Notion)
  - Invitation links (Slack, Discord, Trello, Jira)
  - S3/GCS presigned URLs (reveal bucket names and paths)
  - Password reset and account activation links
  - OAuth authorization URLs with tokens in parameters
  - Internal tool URLs (Jenkins, Grafana, Kibana)
- **Confirm**: Shortened URLs resolve to sensitive internal resources or tokens.

---

## §7 Validate findings

For every sensitive finding from §1–§6:

1. **Check live access.** Cached/archived content may point to pages now removed. Fetch the URL and confirm it still responds.
2. **Verify credentials.** Use safe, non-destructive verification (KeyHacks: https://github.com/streaak/keyhacks). Report validity status: `valid`, `expired`, `unknown`.
3. **Tag the source.** Every finding MUST include which engine or archive surfaced it.

---

## Completion gate

Dorking and archive mining for an assigned host is complete when ALL of the following are true:

1. Google dorked with all four dork categories (sensitive files, admin panels, source/config, credentials).
2. Bing `ip:` co-hosting check performed on every known IP for the host.
3. Yandex `rhost:` subdomain discovery performed on every root domain.
4. DuckDuckGo cross-check performed on high-value dorks.
5. Wayback/CommonCrawl URL harvesting completed and filtered for sensitive patterns.
6. URLTeam search performed for the target domain.
7. All findings saved to `case/artifacts/LANE-n/` with source tags.
8. Leaked credentials verified for validity.

---

## Operator quick reference

| Operator | Google | Bing | Yandex | DDG |
|---|---|---|---|---|
| Site restrict | `site:` | `site:` | `site:` / `host:` | `site:` |
| File type | `filetype:` / `ext:` | `filetype:` / `ext:` | `mime:` | `filetype:` |
| In URL | `inurl:` | (use `site:` + keywords) | `inurl:` | `inurl:` |
| In title | `intitle:` | `intitle:` | `title:` | `intitle:` |
| In body text | `intext:` | `inbody:` | (default search) | `inbody:` |
| By IP address | — | `ip:` (**exclusive**) | — | — |
| Reverse host | — | — | `rhost:` (**exclusive**) | — |
| Stream set | — | `instreamset:` (**exclusive**) | — | — |
| Has feed | — | `hasfeed:` (**exclusive**) | — | — |
| Language | (via settings) | `language:` | `lang:` | `region:` |
| Location | (via settings) | `loc:` | — | `region:` |
| Date filter | `before:`/`after:` | — | `date:` | — |
| Anchor text | — | `inanchor:` | `$anchor()` | — |
| Exclude | `-` | `NOT` / `-` | `-` / `~~` | `-` |
| Exact match | `"phrase"` | `"phrase"` | `"phrase"` / `!word` | `"phrase"` |
