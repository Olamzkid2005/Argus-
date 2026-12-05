# Proxy / Gateway Reference

> Methodology for auditing reverse proxies, API gateways, load balancers, and ingress controllers.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Reverse proxies (Nginx, HAProxy, Envoy, Traefik)
- API gateways (Zuul, Kong, Ambassador, APISIX)
- Load balancers, ingress controllers
- CDN edge logic, WAF engines
- Service mesh data planes

---

## Primary Vulnerability Classes

### 1. HTTP Request Smuggling

- Content-Length / Transfer-Encoding conflicts between proxy and backend
- TE.CL, CL.TE, TE.TE (obfuscated) variants
- HTTP/2 → HTTP/1.1 downgrade smuggling (H2.CL, H2.TE)
- Connection reuse behavior differences

**Audit:**
- How does the proxy parse Content-Length and Transfer-Encoding?
- What happens with conflicting headers?
- Does the proxy strip or forward ambiguous headers?
- How are connections reused with backends?

### 2. Path Traversal / Normalization Abuse

- Path normalization differences between proxy and backend
- URL encoding/decoding inconsistencies (double encoding, `%2e%2e/`)
- Backslash vs forward slash handling
- Path parameter injection (`/path;param/traversal`)
- Fragment handling differences

**Audit:**
```
Proxy normalizes: /api/../admin → /admin (blocked)
Backend receives: /api/../admin (not normalized) → resolves to /admin
Or: Proxy doesn't normalize, backend does → bypass proxy ACLs
```

### 3. Header Injection / Manipulation

- X-Forwarded-For / X-Real-IP spoofing
- Internal headers trusted without validation (X-Internal, X-Admin)
- Hop-by-hop header abuse (Connection header stripping)

### 4. Response Queue Poisoning

- Response desync between proxy and backend
- Pipeline confusion (response matched to wrong request)
- Cross-user response leakage

### 5. Routing Abuse

- Route hijacking via header/path manipulation
- Service name injection in routing decisions
- Wildcard route matching abuse

### 6. Cache Poisoning

- Unkeyed headers influencing response content
- Cache key normalization differences
- Vary header manipulation
- Web cache deception (caching authenticated responses)

### 7. SSRF via Proxy

- Proxy configured to forward to attacker-controlled origins
- DNS rebinding through proxy
- Protocol smuggling through proxy (HTTP → internal protocols)
- Redirect following from untrusted origins

---

## Architecture Analysis

```
Client ──▶ [Proxy/Gateway] ──▶ [Backend(s)]
                │
        Audit this boundary:
        - Parser differentials
        - Header trust assumptions
        - Path normalization differences
        - Connection reuse behavior
        - Error handling differences
```

### Key Differential Analysis

For every behavior, compare proxy and backend:
- How is the URL parsed?
- How are headers normalized?
- How is the body length determined?
- How are connections managed?
- How are errors handled?

---

## Filter/Middleware Pipeline

Many proxies have filter/middleware pipelines:

```
Request → Filter1 → Filter2 → ... → FilterN → Backend
                                                  ↓
Response ← Filter1 ← Filter2 ← ... ← FilterN ← Backend
```

**Audit each filter for:**
- Can it be bypassed via ordering?
- Does it modify the request in ways that affect downstream filters?
- Does it introduce new trust assumptions?
- Can filter chain ordering be manipulated?

---

## Zuul-Specific

- Pre/Route/Post filter abuse
- Ribbon/Eureka service discovery manipulation
- Dynamic routing configuration
- Custom filter injection
- Servlet container interaction

## Envoy-Specific

- Lua/WASM filter sandbox escape
- xDS API manipulation (control plane compromise)
- HTTP/2 codec bugs
- Internal redirect handling
- ext_authz bypass via path normalization

## Nginx-Specific

- `alias` directive path traversal
- `$uri` vs `$request_uri` confusion
- `try_files` with user-controlled paths
- Merge slash behavior differences
- `proxy_pass` URI handling edge cases

---

## Key Questions

1. What parser differentials exist between proxy and backend?
2. Can request smuggling desync the connection?
3. Are internal routing headers spoofable from external requests?
4. Does the proxy correctly enforce access controls that can't be bypassed via normalization?
5. Can the cache be poisoned to serve malicious content to other users?
6. What happens when the proxy encounters malformed requests?
