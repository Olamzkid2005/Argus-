---
name: web2-recon
description: Web recon protocol — subdomain enumeration, live host discovery, URL crawling, directory fuzzing, JS analysis, API spec discovery, secret scanning, port scanning, GitHub dorking, continuous monitoring. Use when starting recon on any web target or when asked about asset discovery, subdomain enumeration, or attack surface mapping.
version: 2.0.0
revision_date: 2026-09-07
license: MIT
category: redteam
tags: [web, recon, redteam, protocol]
---

# Web Recon Pipeline

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

> This protocol is a lens, not a boundary. Every check below is mandatory, but the tool used to perform it is your choice. The examples are proven starting points — extend, substitute, and combine with your own knowledge and web search at every step.

## Goal

Discover the full attack surface of a web target: subdomains, live hosts, URLs, JS assets, API specs, secrets, open ports — prioritized for hunting. Output is a structured recon package ready for vulnerability discovery.

## Signals (when to use)

- Starting recon on any web target
- Asset discovery / subdomain enumeration needed
- Attack surface mapping requested
- Transitioning from scope definition to active hunting
- Bug bounty program onboarding

## Target scoring — go / no-go

Score before spending time. Skip if score < 4.

| Criterion | Points |
|---|---|
| Max bounty >= $5K | +2 |
| Large user base (>100K) or handles money | +2 |
| Program launched < 60 days ago | +2 |
| Complex features: API, OAuth, file upload, GraphQL | +1 |
| Recent code/feature changes (GitHub, changelog) | +1 |
| Private program (less competition) | +1 |
| Tech stack you know | +1 |
| Source code available | +1 |
| Prior disclosed reports to study | +1 |

**< 4:** Skip
**4-5:** Only if nothing better available
**6-8:** Good — spend 1-3 days
**>= 9:** Excellent — spend up to 1 week

### Hard kill signals

1. Max bounty < $500 → not worth your time
2. All recent reports are N/A or duplicate → hunters saturated it
3. Scope is only a static marketing page → no attack surface
4. Company < 5 employees with no revenue → won't pay
5. Explicitly excludes your planned bug class in rules

### The 5-minute rule

If a target shows nothing interesting after 5 minutes of recon, move on. Don't burn hours on dead surface.

**5-minute kill signals:**
- All subdomains return 403 or static marketing pages
- No API endpoints visible in URLs
- No JavaScript bundles with interesting endpoint paths
- Vulnerability scanner returns 0 medium/high findings
- No forms, no authentication, no user data

---

## Mandatory checks

Every check below MUST be performed. Tool choice is yours — examples are given as "e.g." or "or equivalent." Extend with your own knowledge and web search at every step.

### 1. Subdomain discovery (passive + active)

MUST collect subdomains from at least 3 independent passive sources. Active brute-forcing is recommended but optional depending on scope rules.

**Passive sources to query (e.g.):**
- Certificate Transparency logs (e.g., crt.sh, Certspotter)
- DNS aggregation APIs (e.g., ProjectDiscovery Chaos API, SecurityTrails, VirusTotal)
- Multi-source passive enumeration (e.g., subfinder, assetfinder, amass passive, or equivalent)

**Example implementation:**

```bash
TARGET="target.com"

# Source 1: crt.sh certificate transparency (no API key needed)
curl --max-time 30 --connect-timeout 10 -s "https://crt.sh/?q=%.${TARGET}&output=json" \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | sort -u > /tmp/subs.txt
echo "[+] crt.sh: $(wc -l < /tmp/subs.txt) subdomains"

# Source 2: Chaos API (ProjectDiscovery)
curl --max-time 30 --connect-timeout 10 -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/subs.txt

# Source 3+: subfinder, assetfinder, or equivalent multi-source tools
subfinder -d $TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only $TARGET | anew /tmp/subs.txt

echo "[+] Total subdomains after all sources: $(wc -l < /tmp/subs.txt)"
```

Extend with your own knowledge: additional sources include Shodan, Censys, FOFA, Hunter.io, DNS dumpster, Rapid7 FDNS dataset, archive.org subdomains, Google/Bing dorking (`site:*.target.com`), SPF/DMARC record enumeration, CSP header parsing.

### 2. DNS resolution and live host detection

MUST resolve all discovered subdomains and identify live HTTP(S) services. MUST test both HTTP and HTTPS — many services only respond on one protocol.

**Example implementation:**

```bash
# Preferred: dnsx + httpx (concurrent, fast)
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt

echo "[+] Live hosts: $(wc -l < /tmp/live.txt)"
```

See [Toolchain fallback patterns](#toolchain-fallback-patterns) below if `dnsx` or `httpx` are unavailable.

### 3. URL harvesting (crawl + archive)

MUST collect URLs from both active crawling AND passive archives. The combination catches endpoints that one source alone will miss — archived URLs reveal deprecated endpoints, crawling catches dynamic/JS-rendered routes.

**Example implementation:**

```bash
# Active crawling (e.g., katana, gospider, hakrawler, or equivalent)
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt

# Passive archives (e.g., waybackurls, gau, commoncrawl, or equivalent)
echo $TARGET | waybackurls | anew /tmp/urls.txt
gau $TARGET --subs | anew /tmp/urls.txt

echo "[+] Total URLs: $(wc -l < /tmp/urls.txt)"
```

### 4. Port scanning

MUST scan at minimum these high-value ports beyond 80/443. Non-standard ports frequently expose admin panels, debug services, internal APIs, and databases.

**High-value port list:**

| Port | Common service |
|---|---|
| 8080 | Alt HTTP, Tomcat, Jenkins, Spring Boot |
| 8443 | Alt HTTPS, management interfaces |
| 3000 | Grafana, Node.js dev servers, Gitea |
| 4000 | Dev servers, Phoenix (Elixir) |
| 5000 | Flask dev, Docker registry |
| 8000 | Django dev, alt HTTP |
| 8888 | Jupyter Notebook, CDAP |
| 9000 | SonarQube, Portainer, PHP-FPM |
| 9090 | Prometheus, Cockpit |
| 9200 | Elasticsearch |
| 6379 | Redis |
| 27017 | MongoDB |

**Example wins:** `:8080/actuator/env` (Spring Boot secrets), `:9200/_cat/indices` (Elasticsearch data), `:6379` (unauthenticated Redis)

**Example implementation:**

```bash
# Preferred: naabu or equivalent fast port scanner
cat /tmp/live.txt | awk '{print $1}' | naabu -port 80,443,8080,8443,3000,4000,5000,8000,8888,9000,9090,9200,6379,27017 -silent | tee /tmp/open-ports.txt
```

**Fallback: raw port connectivity test (works anywhere bash is available):**

```bash
for port in 22 80 443 3306 5432 6379 8080 8081 8443 27017; do
  timeout 3 bash -c "echo >/dev/tcp/$TARGET/$port" 2>&1 && echo "PORT $port OPEN" || echo "PORT $port CLOSED/FILTERED"
done
```

### 5. JavaScript analysis

MUST extract endpoints and secrets from JS bundles. Modern SPAs embed API routes, internal URLs, tokens, and configuration in client-side JavaScript. This is one of the highest-signal recon activities.

**What to extract:**
- API endpoints and internal URLs
- Hardcoded secrets (API keys, tokens, credentials)
- Configuration values (Firebase config, backend URLs, feature flags)
- Hidden routes not exposed in the UI

**Example tools:** LinkFinder, SecretFinder, JSFScan, xnLinkFinder, or equivalent.

```bash
# Extract endpoints from JS (e.g., LinkFinder or equivalent)
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com/app.js" -o cli
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com" -d -o cli

# Extract secrets from JS (e.g., SecretFinder or equivalent)
cat /tmp/urls.txt | grep "\.js$" | head -50 | while read url; do
  echo "=== $url ==="
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done
```

**BusyBox-compatible Python regex fallback (works on Alpine, minimal containers):**

BusyBox grep does NOT support `-P` (PCRE/Perl regex). Use Python3 for regex matching on JS bundles:

```bash
# Extract Firebase API keys, config values, URLs, and secrets from JS bundles
curl --max-time 30 --connect-timeout 10 -sk "https://$TARGET/static/js/main.*.js" 2>/dev/null | python3 -c "
import sys, re
content = sys.stdin.read()
for k in re.findall(r'AIza[0-9A-Za-z_-]{35}', content):
    print(f'Firebase API Key: {k}')
for m in re.findall(r'(?:apiUrl|apiKey|authDomain|databaseURL|projectId)[\"\']?\s*[:=]\s*[\"]([^\"\']+)[\"]', content):
    print(f'Config: {m}')
for u in re.findall(r'https?://[a-zA-Z0-9._-]+\.(?:firebaseio|firestore|googleapis|herokuapp)\.com[^\"\\s,]*', content):
    print(f'URL: {u}')
for s in re.findall(r'(?:secret|jwt[_-]?secret|token)[\"\']?\s*[:=]\s*[\"]([a-zA-Z0-9_\-]{16,})[\"]', content):
    print(f'Potential secret: {s}')
" 2>/dev/null

# For React SPAs with chunked bundles — find the main bundle first
main_js=$(curl --max-time 30 --connect-timeout 10 -sk "https://$TARGET:8080/" 2>/dev/null | grep -Eo 'src="([^"]+\.js)"' | sed 's/src="//;s/"//' | head -1)
[ -n "$main_js" ] && curl --max-time 30 --connect-timeout 10 -sk "https://$TARGET:8080/$main_js" | python3 -c "
import sys, re
content = sys.stdin.read()
for m in re.findall(r'https?://[^\"\\s,;\\)]+', content):
    if '://' in m and not 'fonts.' in m:
        print(f'URL: {m}')
for m in re.findall(r'apiUrl[\"\\']?\s*[:=]\s*[\"\\']([^\"\\']+)[\"\\']', content):
    print(f'apiUrl: {m}')
" 2>/dev/null
```

This technique can reveal API backends on non-standard ports that are absent from navigation and DNS naming conventions.

### 6. API spec / Swagger / OpenAPI discovery

MUST fuzz for API documentation endpoints using the wordlist in the [Swagger/OpenAPI discovery paths](#swaggeropenapi-discovery-paths) reference table below. API spec endpoints are the single highest-leverage recon target on any modern .NET / Node / Python / Java backend — the spec discloses every endpoint, HTTP methods, parameter names + types + formats, models, validation rules. Default routes are commonly left enabled in production.

**Critical:** A 404/403 on `/swagger` does NOT mean no spec is exposed. Many .NET projects route the spec under `/api/swagger/v1/swagger.json` rather than `/swagger`. Always test the full path list, not just the root.

**Example implementation:**

```bash
# Fuzz for spec endpoints (e.g., ffuf, feroxbuster, dirsearch, or equivalent)
ffuf -w swagger-paths.txt -u "https://FUZZ.target.com" -mc 200,302 -fs 0 -t 50 -o swagger-hits.json

# Or with httpx for content-aware filtering:
httpx -l live-hosts.txt -path swagger-paths.txt -mc 200 -mr "swagger|openapi" -json | tee swagger-hits.jsonl

# For every hit — extract the attack surface:
jq '.paths | keys' swagger.json > endpoints.txt
jq '.components.schemas' swagger.json > schemas.json   # mass-assignment field candidates
```

**Why this matters for recon-to-hunting handoff:**
- **Spec → mass IDOR/BOLA** — `jq '.paths | keys' swagger.json` becomes the input list for Autorize / per-user endpoint testing.
- **Spec → mass-assignment payload construction** — `components.schemas.UserUpdateDto` enumerates `isAdmin`, `emailVerified`, `tenantId`, `role`.
- **Spec → hidden endpoint discovery** — `/internal/*`, `/debug/*`, `/v0/*`, `/legacy/*` routes documented but never auth-gated.
- **Spec → injection-class seeding** — every parameter's type + format + enum + max-length means payloads pass validation before reaching the sink. Especially valuable against ASP.NET Core where the model binder rejects malformed input before any controller logic.

**Specialized tools (e.g.):** kiterunner (natively ingests OpenAPI spec), sj / Swagger Jacker (purpose-built for Swagger spec exploitation), apidetector (Swagger-UI mass scanner), XSSwagger (detects vulnerable Swagger UI versions, CVE-2018-25031 family), `nuclei -t http/exposures/apis/` (built-in templates for default spec paths).

### 7. Directory and file fuzzing

MUST fuzz for common directories, backup files, admin panels, and sensitive files on every live host.

**Example implementation:**

```bash
# Directory discovery (e.g., ffuf, feroxbuster, gobuster, dirsearch, or equivalent)
ffuf -u "https://target.com/FUZZ" \
     -w ~/wordlists/common.txt \
     -mc 200,201,204,301,302,307,401,403 \
     -ac \
     -t 40 \
     -o /tmp/ffuf-dirs.json

# API endpoint discovery
ffuf -u "https://target.com/api/FUZZ" \
     -w ~/wordlists/api-endpoints.txt \
     -mc 200,201,204,301,302 \
     -ac \
     -t 20

# IDOR fuzzing with authenticated request
ffuf -request /tmp/req.txt \
     -request-proto https \
     -w <(seq 1 10000) \
     -fc 404 \
     -ac \
     -t 10
```

### 8. Secret scanning

MUST scan discovered JS files and code for hardcoded secrets. Use both automated tools and manual grep patterns.

**Example implementation:**

```bash
# Automated scanner (e.g., trufflehog, gitleaks, or equivalent)
trufflehog filesystem --only-verified recon/$TARGET/ 2>/dev/null

# Manual grep for common secret patterns in downloaded JS
wget -q -r -l 1 -A "*.js" -P /tmp/js-files/ "https://$TARGET" 2>/dev/null
grep -rn "api_key\|apiKey\|client_secret\|access_token\|private_key\|AWS_SECRET\|AKIA" /tmp/js-files/ 2>/dev/null
```

Also see [JavaScript analysis](#5-javascript-analysis) above for the Python regex extraction fallback — it catches Firebase keys, JWT secrets, and API URLs that grep misses.

### 9. GitHub / source code dorking

MUST search public code repositories for target secrets if the target has public repos or an identifiable GitHub organization.

**Dork patterns (search on github.com or via API):**

```
org:TARGET_ORG password
org:TARGET_ORG api_key
org:TARGET_ORG "Authorization: Bearer"
org:TARGET_ORG .env
org:TARGET_ORG "BEGIN RSA PRIVATE KEY"
```

**Example implementation:**

```bash
TARGET_ORG="TargetOrgName"

# CLI with gh (GitHub CLI) or equivalent:
gh search code "api_key" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | jq '.'
gh search code "password" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | head -20

# GitDorker or equivalent automated dorking tool:
python3 ~/tools/GitDorker/GitDorker.py -t GITHUB_TOKEN -d ~/tools/GitDorker/Dorks/alldorksv3 -q "$TARGET" -org
```

Extend with your own knowledge: also search Pastebin, Postman public workspaces, npm packages published by the org, Docker Hub images, and GitLab/Bitbucket public repos.

### 10. Default credentials check

For every discovered service with a login interface, MUST check default credentials.

**Reference databases:**
- https://default-password.info/
- https://cirt.net/passwords/
- https://www.passwordsdatabase.com/
- https://github.com/ihebski/DefaultCreds-cheat-sheet

Also use your own knowledge of default credentials for the identified product/version. Common examples: `admin:admin`, `admin:password`, `root:root`, `test:test`, Tomcat `tomcat:s3cret`, Jenkins (no auth by default), Elasticsearch (no auth by default), Redis (no auth by default), MongoDB (no auth by default), Grafana `admin:admin`, Spring Boot Actuator (no auth by default).

### 11. Tech stack detection

MUST fingerprint the technology stack of every live host. Tech stack determines which bug classes to hunt first.

```bash
# Response headers reveal backend
curl --max-time 30 --connect-timeout 10 -sI https://target.com | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"

# Common signals:
# Server: nginx + X-Powered-By: PHP/7.4 → PHP backend
# Server: gunicorn OR X-Powered-By: Express → Python/Node.js
# X-Powered-By: ASP.NET → .NET
# Server: Apache Tomcat → Java
# X-Runtime: Ruby → Ruby on Rails

# Framework from JS bundle paths:
# /_next/static/ → Next.js
# /static/js/main.chunk.js → CRA (React)
# /packs/ → Ruby on Rails + Webpacker
# /__nuxt/ → Nuxt.js (Vue)
```

See the [Tech stack → primary bug class map](#tech-stack--primary-bug-class-map) reference table to prioritize hunting once the stack is identified.

### 12. Vulnerability scanning

MUST run a template-based vulnerability scanner against all live hosts for known exposures.

```bash
# e.g., nuclei or equivalent
nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
```

---

## Attack surface triage

After mandatory checks are complete, triage the collected data to prioritize hunting targets.

### Find interesting targets in URL list

```bash
# Parameters worth testing
cat /tmp/urls.txt | grep -E "[?&](id|user|file|path|url|redirect|next|src|token|key|api_key)=" | tee /tmp/interesting-params.txt

# API endpoints
cat /tmp/urls.txt | grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" | tee /tmp/api-endpoints.txt

# File upload endpoints
cat /tmp/urls.txt | grep -E "upload|file|attachment|document|image|avatar|photo|media" | tee /tmp/uploads.txt

# Admin/internal paths
cat /tmp/urls.txt | grep -E "/admin|/internal|/debug|/test|/staging|/dev|/management|/console" | tee /tmp/admin-paths.txt

# Authentication endpoints
cat /tmp/urls.txt | grep -E "/oauth|/login|/auth|/sso|/saml|/oidc|/callback|/token" | tee /tmp/auth-paths.txt
```

### gf patterns (quick classification)

```bash
# gf (github.com/tomnomnom/gf) or equivalent pattern matcher
cat /tmp/urls.txt | gf xss | tee /tmp/xss-candidates.txt
cat /tmp/urls.txt | gf ssrf | tee /tmp/ssrf-candidates.txt
cat /tmp/urls.txt | gf idor | tee /tmp/idor-candidates.txt
cat /tmp/urls.txt | gf sqli | tee /tmp/sqli-candidates.txt
cat /tmp/urls.txt | gf redirect | tee /tmp/redirect-candidates.txt
cat /tmp/urls.txt | gf lfi | tee /tmp/lfi-candidates.txt
cat /tmp/urls.txt | gf rce | tee /tmp/rce-candidates.txt
```

### Prioritize after triage

```
Priority 1: API endpoints with ID parameters → IDOR candidates
Priority 2: File upload features → XSS/RCE candidates
Priority 3: OAuth/SSO flows → auth bypass candidates
Priority 4: Search/filter with user input → SQLi/SSRF/SSTI candidates
Priority 5: Admin/debug endpoints → auth bypass candidates
```

---

## Extend with your own knowledge

The checks above are the minimum. At every stage, supplement with:

- **Your own knowledge** of the target's technology, industry, and common misconfiguration patterns
- **Web search** for target-specific writeups, disclosed reports, CVEs, and configuration guides
- **Additional tools** you know that aren't listed here
- **Creative recon techniques**: CORS probing, cache poisoning discovery, websocket enumeration, CNAME-based service identification, mail server enumeration (MX records), TXT record secrets, cloud metadata endpoints
- **Passive intelligence**: LinkedIn for employee tech stacks, job postings for technology clues, Wayback Machine for old versions with different security posture, Google cache for recently-removed pages

---

## Reference tables

### Tech stack → primary bug class map

| Stack | Hunt First | Hunt Second |
|---|---|---|
| Ruby on Rails | Mass assignment | IDOR (`:id` routes) |
| Django | IDOR (ModelViewSet, no object perms) | SSTI (mark_safe) |
| Flask | SSTI (render_template_string) | SSRF (requests lib) |
| Laravel | Mass assignment ($fillable) | IDOR (Eloquent, no ownership) |
| Express (Node.js) | Prototype pollution | Path traversal |
| Spring Boot | Actuator endpoints (/actuator/env) | SSTI (Thymeleaf) |
| ASP.NET | ViewState deserialization | Open redirect (ReturnUrl) |
| Next.js | SSRF via Server Actions | Open redirect via redirect() |
| GraphQL | Introspection → auth bypass on mutations | IDOR via node(id:) |
| WordPress | Plugin SQLi | REST API auth bypass / CORS credential reflect |

### Swagger/OpenAPI discovery paths

Save as `swagger-paths.txt` and use with directory fuzzing (check 6):

```
# NSwag / Swashbuckle (ASP.NET Core)
/swagger
/swagger/
/swagger/index.html
/swagger/ui/index.html
/swagger/v1/swagger.json
/swagger/v2/swagger.json
/swagger/v3/swagger.json
/swagger/docs/v1
/swagger/docs/v2
/swagger-ui
/swagger-ui/
/swagger-ui.html
/swagger-resources
/swagger-resources/configuration/ui
/nswag
/nswag/index.html
/api/swagger
/api/swagger.json
/api/swagger/v1/swagger.json
/api/openapi
/api/openapi.json
/api/v1/swagger.json
/api/v2/swagger.json
/api-docs
/api-docs/swagger.json

# OpenAPI generic
/openapi
/openapi.json
/openapi.yaml
/openapi.yml
/openapi/v1.json
/openapi/v2.json
/openapi/v3.json
/.well-known/openapi.json

# Java / Spring (Springfox / springdoc)
/v2/api-docs
/v3/api-docs
/v3/api-docs.yaml
/v3/api-docs/swagger-config
/swagger-ui/index.html

# Python (FastAPI / Flask-RESTPlus / Connexion / DRF)
/docs
/docs/
/redoc
/redoc/
/openapi.json
/swagger.json
/swagger/?format=openapi
/swagger.yaml

# Express / Node / Hapi
/api-docs
/api-docs.json
/swagger.json
/swagger-stats
/graphql-docs

# GraphQL adjacent (often co-located)
/graphql
/graphiql
/playground
/altair
/voyager
/graphql/console
/graphql-explorer

# ReDoc / RapiDoc / Stoplight / alt UIs
/redoc
/redoc.html
/redoc-ui.html
/rapidoc
/rapidoc.html
/stoplight
/elements

# Misc / dev-leftover
/actuator
/actuator/openapi
/actuator/mappings
/q/openapi
/q/swagger-ui
/docs/swagger.json
/api/v1/docs
/api/v2/docs
/internal/swagger
/admin/swagger
/management/swagger
```

### Toolchain fallback patterns

The projectdiscovery Go binaries (`dnsx`, `httpx`, `naabu`) occasionally `SIGSEGV` on macOS arm64 due to a cgo / system-resolver interaction. The crash signature is identical regardless of install method — both `brew install` and `go install github.com/projectdiscovery/<tool>@latest` produce binaries that segfault at the same address. Smoke-test once before relying on them in a real engagement:

```bash
dnsx -version   # if SIGSEGV: use the dig fallback below
httpx -version  # if SIGSEGV: use the curl fallback below
```

#### `dnsx` (preferred) or `dig` fallback

```bash
# Preferred: dnsx (concurrent, 50-100x faster at scale)
dnsx -silent -l subs.txt -a -resp-only -o resolved.txt

# Fallback: dig (sequential, only if dnsx binary unavailable)
while read s; do
  ips=$(dig +short +tries=1 +time=3 "$s" \
    | grep -E '^[0-9.]+$' \
    | paste -sd, -)
  [ -n "$ips" ] && echo "$s|$ips"
done < subs.txt
```

#### `httpx` → `curl` fallback

```bash
# Replaces: httpx -l subs.txt -silent -status-code -title -tech-detect
while read s; do
  resp=$(curl --max-time 30 --connect-timeout 10 -s -L -m 5 -o /tmp/body \
    -w "%{http_code}|%{url_effective}|%{header_server}" \
    "https://$s")
  code=$(echo "$resp" | cut -d'|' -f1)
  if [ "$code" != "000" ]; then
    title=$(grep -oE '<title[^>]*>[^<]*</title>' /tmp/body | head -1 | sed 's/<[^>]*>//g')
    echo "$s|$resp|$title"
  fi
done < subs.txt
```

**Trade-off:** Serial vs. concurrent. The fallback handles ~24 subdomains in 14 seconds; the same workload on `httpx` with default 50 threads finishes in 2-3 seconds. For VDP-scale recon (< 100 subdomains) the fallback is fine. For mass recon (1000+) fix the toolchain first.

### Output organization

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
mkdir -p $RECON_DIR

# Standard output structure:
# $RECON_DIR/subdomains.txt     — deduplicated subdomain list
# $RECON_DIR/live-hosts.txt     — live hosts with status codes, titles, tech
# $RECON_DIR/urls.txt           — full URL corpus
# $RECON_DIR/nuclei.txt         — vulnerability scanner results
# $RECON_DIR/open-ports.txt     — port scan results
# $RECON_DIR/swagger-hits.json  — API spec discovery results
```

---

## Dual-track parallel recon (for multi-target batches)

When testing 15-20+ targets across multiple sectors, use a dual-track approach:

**Track 1 — Manual fast probe (you do this while Track 2 runs)**
1. Probe each domain with `curl --max-time 10 --connect-timeout 5 -sI` for alive check + server headers (takes ~30s per 5 domains)
2. Immediately check promising signals: WordPress link headers, CORS origins, interesting cookies
3. Run subdomain enumeration on interesting domains while they're fresh in mind
4. Chase live subdomains immediately (app., dashboard., staging., etc.)

**Track 2 — Automated scanner (background)**
- Launch a scanner with bounded delays and parallel tasks
- The scanner does the systematic work: CMS detection, CORS test, sensitive file check, subdomain enum for every domain
- Check progress periodically; by the time it finishes you already have the high-signal findings

**Why this works:**
- Manual probes reveal high-value targets (CRITICAL CORS, WP users, exposed staging) in the first 5 minutes
- The automated scanner validates the rest without burning your attention on dead targets
- Subdomains found manually can be probed immediately while the scanner is still running
- In practice this approach has revealed 3 CRITICAL CORS + 11 exposed WP users + 95 subdomains within 15 minutes of manual work across 20 targets

### 30-minute recon protocol

**Minutes 0-5: Read program page**
- Note ALL in-scope assets (every domain listed)
- Read out-of-scope list carefully — common trap
- Check safe harbor statement
- Note impact types accepted (some exclude "low")
- Check average bounty amount (signals program generosity)

**Minutes 5-15: Asset discovery**
— Run the mandatory checks above (subdomain discovery, DNS resolution, URL harvesting). Focus on live-hosts output.

**Minutes 15-25: Surface map**
— Run gf patterns and the interesting-params grep (attack surface triage section).

**Minutes 25-30: Manual exploration**
— Open an intercepting proxy (e.g., Burp Suite, Caido, mitmproxy, or equivalent). Browse the app:
1. Register an account
2. Perform main user actions (create/read/update/delete resources)
3. Note all API calls in proxy history
4. Look for endpoints not in your URL list

---

## Continuous monitoring (optional, for long engagements)

Set up once per target. Alerts you before other hunters.

### New subdomain alerts (daily cron)

```bash
#!/bin/bash
TARGET="target.com"
KNOWN="/tmp/$TARGET-subs-known.txt"

subfinder -d $TARGET -silent > /tmp/$TARGET-subs-fresh.txt
curl --max-time 30 --connect-timeout 10 -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/$TARGET-subs-fresh.txt

# Diff against known
NEW=$(comm -23 <(sort /tmp/$TARGET-subs-fresh.txt) <(sort $KNOWN 2>/dev/null))

if [ -n "$NEW" ]; then
  echo "NEW SUBDOMAINS: $NEW"
  echo "$NEW" >> $KNOWN
fi

# Schedule: crontab -e → 0 8 * * * /bin/bash ~/monitors/subs-watch.sh
```

### GitHub commit watch

```bash
#!/bin/bash
REPO="TargetOrg/target-app"
LAST_SHA="/tmp/$REPO-last-sha.txt"

CURRENT=$(curl --max-time 30 --connect-timeout 10 -s "https://api.github.com/repos/$REPO/commits?per_page=1" | jq -r '.[0].sha')
KNOWN=$(cat $LAST_SHA 2>/dev/null)

if [ "$CURRENT" != "$KNOWN" ]; then
  echo "New commit on $REPO: $CURRENT"
  echo $CURRENT > $LAST_SHA
  # Get changed files — prioritize auth/permission changes
  curl --max-time 30 --connect-timeout 10 -s "https://api.github.com/repos/$REPO/commits/$CURRENT" \
    | jq -r '.files[].filename' | grep -E "auth|middleware|route|permission|role|admin"
fi

# Schedule: */30 * * * * /bin/bash ~/monitors/github-watch.sh
```

---

## Completion criteria

Recon is complete when you have:

1. Deduplicated subdomain list with resolution status
2. Live hosts with tech stack fingerprints
3. URL corpus classified by parameter type
4. JS analysis results (endpoints + secrets)
5. API specs downloaded and parsed where found
6. Port scan results with service identification
7. Default credential checks performed on all login interfaces
8. GitHub/source dorking completed for public repos
9. Information gaps documented (what you couldn't reach and why)

---

## Pitfalls

- **Recon without triage** — collecting 10,000 subdomains without prioritizing which to test is data collection, not recon.
- **HTTP probe without HTTPS** — many services only respond on HTTPS. Test both protocols.
- **Screenshot collection without analysis** — automated screenshots are useful only if you review them. Unique login pages, error messages, and CMS identifiers are the value.
- **Port scanning without service identification** — open port 8443 might be anything. Banner grab and identify the actual service.
- **Stale recon data** — subdomain data older than 30 days is increasingly unreliable. Refresh recon for each engagement.
- **Swagger root-only testing** — a 404 on `/swagger` does NOT mean no spec exists. Test the full path list.
- **Skipping default credential checks** — Redis, Elasticsearch, MongoDB, Grafana, Jenkins, Spring Boot Actuator are often deployed with no authentication by default.

---

## Verification

1. **Core recon tools** — confirm key tools are installed:
   ```bash
   which subfinder httpx nuclei katana 2>/dev/null | wc -l | xargs -I{} echo "{} of 4 core tools found"
   ```
2. **HTTP probe** — confirm httpx works:
   ```bash
   echo "example.com" | httpx -silent -status-code 2>/dev/null && echo "PASS: httpx operational" || echo "NOTE: httpx not installed — use curl fallback"
   ```

---

## Related Skills & Chains

- **`offensive-osint`** — When recon needs concrete probes / wordlists / regexes beyond the basic pipeline. Workflow primitive: this skill produces the URL set; `offensive-osint` provides the secret regexes, GraphQL/Swagger paths, and identity-fabric probes you apply to that URL set.
- **`osint-methodology`** — When you need a severity rubric for what you discovered. Workflow primitive: after recon outputs `subdomains.txt` / `live-hosts.txt` / `urls.txt`, score each asset against `osint-methodology`'s findings rubric to decide what gets a finding versus what stays in the asset graph.
- **`hunt-subdomain`** — When recon surfaces stale CNAMEs / dangling DNS. Workflow primitive: any subdomain in `subdomains.txt` whose CNAME points to S3 / GitHub Pages / Heroku / Shopify / Azure should auto-route to `hunt-subdomain` for takeover validation.
- **`security-arsenal`** — When the URL set is classified by `gf` and ready for active testing. Workflow primitive: `gf xss/ssrf/sqli/idor` output names become payload-class queries against `security-arsenal`'s payload library.
- **`bb-methodology`** — When recon completes and Phase 1 transitions to Phase 2 (Mapping). Workflow primitive: hand the live host + URL set back to `bb-methodology` Phase 2 for endpoint mapping and Phase 3 vulnerability discovery routing.

---
