# .NET Platform Reference

> Methodology for auditing ASP.NET, .NET Core, C# applications, and .NET-based infrastructure.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- ASP.NET Core / ASP.NET Framework web applications
- .NET microservices, APIs (Web API, minimal APIs)
- Blazor applications (Server, WebAssembly)
- SignalR real-time applications
- .NET MAUI / WPF desktop applications
- Azure Functions, .NET-based serverless

---

## Primary Vulnerability Classes

### 1. Insecure Deserialization

**Critical .NET deserializers:**
- `BinaryFormatter` — **always dangerous**, allows arbitrary code execution
- `NetDataContractSerializer` — type-resolving, gadget chains available
- `SoapFormatter` — similar to BinaryFormatter
- `LosFormatter` / `ObjectStateFormatter` — ViewState deserialization
- `JavaScriptSerializer` with `SimpleTypeResolver`
- `Json.NET` with `TypeNameHandling != None`
- `XmlSerializer` with attacker-controlled type

**Gadget chains:** `TypeConfuseDelegate`, `PSObject`, `ObjectDataProvider`, `WindowsIdentity`, ysoserial.net payloads

**Audit:** Search for any usage of above deserializers. If they process untrusted input, it's likely exploitable.

### 2. ViewState Attacks

- ViewState MAC validation disabled (`enableViewStateMac="false"`)
- Known machine key → ViewState deserialization RCE
- Machine key in web.config committed to source control

### 3. Server-Side Request Forgery

- `HttpClient`, `WebRequest`, `WebClient` with user-controlled URLs
- SSRF via XML external entities (XXE)
- Redirect following to internal resources

### 4. SQL Injection

- Raw SQL via `FromSqlRaw()`, `ExecuteSqlRaw()` with string interpolation
- Stored procedures with dynamic SQL
- LINQ query manipulation (rare but possible with dynamic LINQ)
- `SqlCommand` with string concatenation

### 5. Authentication / Authorization

- Missing `[Authorize]` attributes on controllers/actions
- Improper claim/role validation
- JWT misconfiguration (weak key, wrong algorithm)
- Cookie authentication without proper flags (Secure, HttpOnly, SameSite)
- Identity framework misconfiguration

### 6. Path Traversal

- `Path.Combine()` with user input (absolute path overrides base)
- File operations without `Path.GetFullPath()` canonicalization
- Static file serving misconfiguration

### 7. XML Processing

- `XmlDocument.Load()` without prohibiting DTDs → XXE
- `XmlReader` without `DtdProcessing.Prohibit`
- XSLT processing with untrusted stylesheets

---

## ASP.NET Core Specific

### Middleware Pipeline
```
Request → Middleware1 → Middleware2 → ... → Endpoint
Check: ordering of auth/authz middleware
Check: can middleware be bypassed via routing?
Check: are error handling paths secure?
```

### Razor/Blazor
- `@Html.Raw()` with user input → XSS
- Blazor Server: SignalR circuit hijacking
- Component parameter injection

### Model Binding
- Over-posting / mass assignment (binding to unintended properties)
- Custom model binders with deserialization
- File upload binding without size/type validation

### Configuration
- Secrets in `appsettings.json` committed to VCS
- Environment variable injection
- User Secrets misuse
- Connection strings with embedded credentials

---

## Key Functions to Audit

| Function | Risk |
|---|---|
| `BinaryFormatter.Deserialize()` | RCE via deserialization |
| `JsonConvert.DeserializeObject()` with TypeNameHandling | RCE |
| `Process.Start()` | Command injection |
| `Path.Combine()` with user input | Path traversal |
| `FromSqlRaw()` / `ExecuteSqlRaw()` | SQL injection |
| `HttpClient.GetAsync()` with user URL | SSRF |
| `XmlDocument.Load()` | XXE |
| `Assembly.Load()` / `Activator.CreateInstance()` | Dynamic loading |

---

## Key Questions

1. Are any dangerous deserializers used with untrusted input?
2. Is ViewState MAC properly enforced? Is the machine key secure?
3. Are `[Authorize]` attributes consistently applied?
4. Is `Path.Combine()` used safely with user-supplied paths?
5. Are raw SQL queries parameterized?
6. Is XML processing configured to prevent XXE?
