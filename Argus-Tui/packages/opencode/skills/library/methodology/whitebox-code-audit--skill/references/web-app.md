# Web Application / Enterprise Backend Reference

> Methodology for auditing web applications, APIs, enterprise middleware, and backend services.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- HTTP-facing applications (REST, GraphQL, SOAP, gRPC-web)
- Monoliths, microservices, API gateways
- Frameworks: Spring, Django, Rails, ASP.NET, Express, FastAPI, Laravel
- Authentication/authorization logic
- Session management, multi-tenancy

---

## Primary Vulnerability Classes

### 1. Authentication Bypass

**Hunt for:**
- Missing authentication on sensitive endpoints
- JWT vulnerabilities (`alg: none`, key confusion, weak secrets, expiry bypass)
- OAuth/OIDC misconfigurations (open redirect, token leakage, state parameter missing)
- Password reset flow abuse (token reuse, predictable tokens, race conditions)
- Session fixation and session prediction
- Authentication logic flaws (early return, exception handling bypass)
- Multi-step auth bypass (skipping steps)

**Trace pattern:**
```
HTTP request → auth middleware → handler
Check: Can any request bypass the auth middleware chain?
Check: Does the handler assume auth was checked but doesn't verify?
```

### 2. Authorization / Access Control

**Hunt for:**
- IDOR (Insecure Direct Object References) — using user-supplied IDs without ownership checks
- Missing role/permission checks on state-changing operations
- Horizontal privilege escalation (accessing other users' data)
- Vertical privilege escalation (regular user → admin)
- Inconsistent authorization between UI and API
- Path-based authorization bypass (e.g., `/admin/../user/settings`)
- GraphQL authorization gaps (nested resolver permissions)

**Trace pattern:**
```
Request with user-controlled ID → data access layer
Check: Is ownership/permission verified between authentication and data retrieval?
```

### 3. Injection

**Hunt for:**
- SQL injection (string concatenation in queries, ORM bypass via raw queries)
- NoSQL injection (MongoDB operator injection, aggregation pipeline injection)
- LDAP injection
- Template injection (SSTI in Jinja2, FreeMarker, Thymeleaf, Twig, ERB)
- Expression language injection (SpEL, OGNL, MVEL)
- Log injection / log forging

**Trace pattern:**
```
User input → [sanitization?] → query/template/expression construction → execution
Check: Is parameterization used? Are there bypass paths around sanitization?
```

### 4. Server-Side Request Forgery (SSRF)

**Hunt for:**
- URL fetching with user-controlled URLs (webhooks, URL previews, file imports)
- DNS rebinding opportunities
- Protocol smuggling (file://, gopher://, dict://)
- Partial SSRF (attacker controls path/params but not host — still can hit internal routes)
- SSRF via redirect following
- Cloud metadata endpoint access (169.254.169.254, metadata.google.internal)

**Trace pattern:**
```
User-supplied URL/hostname → HTTP client → internal network
Check: Is the URL validated? Can validation be bypassed (DNS rebinding, redirects, parser differential)?
```

### 5. Insecure Deserialization

**Hunt for:**
- Framework-specific deserialization (see `serialization.md` for details)
- Content-type confusion (accepting XML when JSON expected, triggering different parsers)
- Gadget chains in application dependencies
- Custom deserialization logic with insufficient validation

### 6. File Upload / File Handling

**Hunt for:**
- Unrestricted file upload (type, size, content)
- Upload to web-accessible directory (→ RCE via webshell)
- Path traversal in upload filename
- ZIP slip during archive extraction
- Content-type mismatch exploitation
- SVG/HTML upload → stored XSS
- File overwrite via predictable naming

### 7. Business Logic Flaws

**Hunt for:**
- Race conditions in financial operations (TOCTOU in balance checks)
- Price manipulation via parameter tampering
- Workflow bypass (skipping payment, verification, approval steps)
- Mass assignment / parameter pollution
- Rate limiting bypass
- Abuse of legitimate features for unintended purposes

---

## Framework-Specific Heuristics

### Spring (Java)

- Actuator endpoints exposed without auth (`/actuator/env`, `/actuator/heapdump`)
- SpEL injection in error handling, data binding, or validation
- Mass assignment via `@ModelAttribute` without `@InitBinder`
- Spring Security filter chain ordering issues
- Deserialization via Jackson polymorphic types
- Path normalization differences between Spring and reverse proxy

### Django (Python)

- ORM bypass via `extra()`, `raw()`, or `RawSQL`
- Template injection if user input reaches template rendering
- Missing `@login_required` or permission decorators
- Unsafe `JsonResponse` with user-controlled callbacks
- CSRF token bypass via subdomain

### Rails (Ruby)

- Mass assignment without `strong_parameters`
- `render` with user-controlled template path
- Unsafe `ActiveRecord` queries with string interpolation
- Session secrets exposed in version control
- YAML deserialization (CVE-2013-0156 pattern)
- `send()` with user-controlled method names

### Express / Node.js

- Prototype pollution via deep merge or `Object.assign` with user input
- NoSQL injection in MongoDB queries
- SSRF in `request` / `axios` / `node-fetch`
- Template injection in `ejs`, `pug`, `handlebars`
- `eval()` / `Function()` with user input
- Path traversal via `req.params` without `path.resolve`/`path.normalize`

### ASP.NET

See `references/dotnet.md` for detailed coverage.

### Laravel (PHP)

- Debug mode (`APP_DEBUG=true`) exposing environment variables
- Mass assignment without `$fillable` / `$guarded`
- SQL injection via `DB::raw()` or `whereRaw()`
- Blade template injection
- Deserialization via POP chains in dependencies
- File upload to public storage without validation

---

## Authentication Architecture Patterns to Audit

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│   Client     │────▶│  Auth Layer  │────▶│   Handler    │
│             │     │  (middleware) │     │  (business)  │
└─────────────┘     └──────────────┘     └──────────────┘
                           │
                    Check: Can this be bypassed?
                    Check: Does handler re-verify?
                    Check: What about error paths?
                    Check: What about path normalization?
```

---

## Multi-Tenancy Audit Points

- Tenant isolation in data queries (are tenant IDs enforced at the query level?)
- Cross-tenant API access (can tenant A reference tenant B's resources?)
- Shared infrastructure abuse (cache poisoning, queue injection across tenants)
- Tenant impersonation via admin APIs
- Data leakage in shared caching layers

---

## API-Specific Checks

- **GraphQL:** Introspection enabled, missing field-level authorization, batch query abuse
- **gRPC:** Missing interceptor auth, reflection enabled, message size limits
- **WebSocket:** Missing origin validation, message injection, auth token in URL
