---
name: caido-web
description: Caido (Burp Suite replacement intercepting web proxy) integration for CTF web challenges. Load when a challenge involves an HTTP target and you want captured traffic, request replay, and history search via the Caido proxy.
---

# Caido for CTF Web Challenges

Caido replaces Burp Suite as the intercepting proxy. This skill drives a running
Caido instance through its GraphQL API so the agent's HTTP work is **captured,
replayable, and searchable** — exactly like working in the Repeater/HTTP History
tabs, but scriptable.

A headless Caido instance is auto-started by the `caido` extension on first use.

## One-time setup (only on a fresh Caido install)

Caido needs a **project** for the proxy and history to work, and only a real
(logged-in) user can create one. If `caido_request` / `caido_search` return
"⚠ Caido not ready", do ONE of:

1. **Recommended:** open the Caido GUI once (`caido` from a terminal), log in
   with your free Caido cloud account, and create/open a project (e.g. `ctf`).
   After that, headless automation works for that project.
2. **Or** generate an API token in Caido GUI → Settings, then:
   ```bash
   mkdir -p ~/.pi/caido && echo -n 'YOUR_TOKEN' > ~/.pi/caido/token
   # or: export CAIDO_API_TOKEN=YOUR_TOKEN
   ```

Then re-run the command. Once ready, the footer shows
`🌐 caido · ctf · N reqs`.

## Tools available to the agent

| Tool | Use for |
|------|---------|
| `caido_request` | Send a crafted HTTP request (Repeater). Logged, returns status/headers/body. Prefer this over raw `curl` for manual testing. |
| `caido_search` | Search captured history with **HTTPQL** (`namespace.field.operator:value`): `resp.raw.cont:"flag{"`, `req.method.eq:"POST" and resp.code.eq:500`. |
| `caido_get_request` | Dump the full raw request/response pair by id (from search/history). |
| `caido_history` | List the most recent captured requests. |
| `caido_proxy` | Get the proxy URL + CA cert so crawling/scanning tools route through Caido. |
| `caido_scope` | Add/list scopes (allow/deny host globs) so only the target is captured. |

User command: `/caido [status|start|stop|proxy|httpql|send ...|search ...|get <id>|history]`.

## Recommended web-challenge workflow

### 1. Scope the target
```
caido_scope(action="add", name="ctf", allow=["challenge.ctf.io:1337"], deny=[])
```

### 2. Route recon/crawl traffic through Caido (so it's captured)
Get the proxy details:
```
caido_proxy()
```
Then run crawling/scanning tools with the proxy so **all** traffic lands in
Caido's history (one place to grep later):
```bash
export http_proxy=http://127.0.0.1:8180 https_proxy=http://127.0.0.1:8180
export REQUESTS_CA_BUNDLE=~/.pi/caido/ca.crt SSL_CERT_FILE=~/.pi/caido/ca.crt
curl --cacert ~/.pi/caido/ca.crt -x http://127.0.0.1:8180 http://challenge.ctf.io:1337/
ffuf -x http://127.0.0.1:8180 -u http://challenge.ctf.io:1337/FUZZ -w wordlist
httpx -http-proxy http://127.0.0.1:8180 ...
```

### 3. Craft & iterate with the Repeater
```
caido_request(method="POST", url="http://challenge.ctf.io:1337/login",
  headers=[{name:"Content-Type",value:"application/json"}],
  body='{"user":"admin","pass":"\' OR 1=1--"}')
```
Iterate on payloads; each request is stored with an `id` you can re-fetch with
`caido_get_request`.

### 4. Hunt across all captured traffic with HTTPQL
```
caido_search('resp.raw.cont:"flag{"')                  # leaked flag
caido_search('resp.code.eq:500')                          # error messages
caido_search('req.raw.cont:"cookie"')                          # auth'd requests
caido_search('req.path.regex:/admin|internal/')             # hidden endpoints
caido_search('resp.raw.cont:"location" and resp.code.eq:302') # open redirects
```

### 5. Pivot
Findings from search feed back into crafted `caido_request` calls. When you find
the vuln, capture proof with `caido_get_request <id>` and write the report.

## HTTPQL cheatsheet

Syntax: **`namespace.field.operator:value`** — dots + colon, NO spaces inside
a clause. Join clauses with `and` / `or` / `not` and parentheses.

Namespaces & fields:
  `req.id req.ext req.host req.port req.method req.path req.query req.raw req.created_at req.tls req.len`
  `resp.code resp.raw resp.roundtrip resp.len`

String ops (value quoted): `eq:"x"` `ne:"x"` `cont:"x"` `ncont:"x"` `like:"%x%"` `nlike:"%x%"` `regex:/pat/` `nregex:/pat/`
Int ops (value bare): `eq:200` `ne:200` `gt:200` `gte:200` `lt:200` `lte:200`
Bool: `req.tls.eq:true` / `req.tls.eq:false`

Examples:
```
req.host.eq:"challenge.ctf.io"
req.method.eq:"POST" and resp.code.eq:500
resp.raw.cont:"flag{" or resp.raw.regex:/CTF\{[^}]+\}/
resp.code.gt:400 and resp.raw.cont:"stack"
```

## Notes

- The headless instance runs detached and survives pi quitting; stop it with
  `/caido stop`.
- All requests the agent sends (via `caido_request` or through the proxy) appear
  in the Caido GUI's HTTP History — inspect them there for visual analysis.
- If the instance is managed by the GUI instead, the same tools attach to it
  (they discover any running Caido on localhost).
