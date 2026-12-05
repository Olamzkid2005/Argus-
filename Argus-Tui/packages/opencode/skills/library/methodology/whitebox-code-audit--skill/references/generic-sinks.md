# Generic Sinks Reference

> Cross-cutting dangerous operations that apply across all target categories.
> These are starting points for deeper analysis — never report a sink match alone.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Principle

A sink match is NOT a finding. A sink is a location where dangerous behavior CAN occur.

A finding requires: **attacker-controlled input → traverses trust boundary → reaches sink → causes exploitable behavior**.

---

## Command Execution Sinks

### Direct Execution

| Language | Patterns |
|---|---|
| C/C++ | `system()`, `popen()`, `exec*()`, `posix_spawn()` |
| Java | `Runtime.exec()`, `ProcessBuilder`, `ScriptEngine.eval()` |
| C# | `Process.Start()`, `PowerShell.Create()`, `Invoke-Expression` |
| Python | `os.system()`, `subprocess.*`, `eval()`, `exec()`, `os.popen()` |
| Go | `exec.Command()`, `os.StartProcess()` |
| Ruby | `` `backticks` ``, `system()`, `exec()`, `IO.popen()`, `%x{}` |
| JavaScript | `child_process.exec()`, `child_process.spawn()`, `eval()` |
| PowerShell | `Invoke-Expression`, `& operator`, `Start-Process`, `Invoke-Command` |
| Rust | `Command::new()`, `std::process::Command` |

### Indirect Execution

- Template engines with code execution (Jinja2, FreeMarker, Velocity, EJS, ERB)
- Expression languages (SpEL, OGNL, MVEL, EL)
- Dynamic code loading (`dlopen`, `LoadLibrary`, `Assembly.Load`, `importlib`)
- Reflection-based invocation (`Method.invoke()`, `Activator.CreateInstance()`)
- Script interpreters embedded in applications

---

## SQL / Data Store Injection Sinks

| Language | Patterns |
|---|---|
| Any | String concatenation in SQL queries |
| Java | `Statement.execute()`, `createQuery()` with string concat, JPQL injection |
| C# | `SqlCommand` with string interpolation, raw EF queries |
| Python | `cursor.execute()` with f-strings/format, raw Django queries |
| Go | `db.Query()` / `db.Exec()` with `fmt.Sprintf()` |
| Ruby | `ActiveRecord.where()` with string interpolation |
| Node.js | `sequelize.query()` with string concat, raw MongoDB queries |

Also: NoSQL injection (`$where`, `$gt`, `$regex` in MongoDB), LDAP injection, XPath injection.

---

## File System Sinks

### Path Traversal

- Any file operation using user-controlled path components
- `../` sequences, null bytes in paths, symbolic link following
- Archive extraction (zip slip): `ZipEntry.getName()`, `tarfile.extract()`, `archive/zip`
- Path joining without canonicalization

### File Write → Code Execution

- Writing to web-accessible directories
- Overwriting configuration files
- Writing to cron/scheduled task directories
- Writing to startup/autorun locations
- Template file injection

### Dangerous File Operations

| Language | Patterns |
|---|---|
| C/C++ | `fopen()`, `open()`, `rename()`, `unlink()`, `symlink()`, `readlink()` |
| Java | `new File()`, `Paths.get()`, `Files.*`, `FileInputStream` |
| Python | `open()`, `os.path.join()`, `shutil.*`, `pathlib` |
| Go | `os.Open()`, `os.Create()`, `filepath.Join()`, `ioutil.*` |
| C# | `File.*`, `Directory.*`, `Path.Combine()`, `FileStream` |

---

## Deserialization Sinks

| Language | Patterns |
|---|---|
| Java | `ObjectInputStream.readObject()`, `XMLDecoder`, `XStream`, `Fastjson`, `Jackson` (with polymorphic types), `SnakeYAML.load()` |
| C# | `BinaryFormatter`, `NetDataContractSerializer`, `JavaScriptSerializer`, `Json.NET` (with TypeNameHandling), `XmlSerializer` (with attacker-controlled type) |
| Python | `pickle.loads()`, `yaml.load()` (without SafeLoader), `marshal.loads()`, `shelve` |
| Ruby | `Marshal.load()`, `YAML.load()` (Psych), `ERB` deserialization |
| PHP | `unserialize()`, `json_decode()` → magic methods |
| Node.js | `node-serialize`, `js-yaml` (with custom tags), prototype pollution |

---

## Server-Side Request Forgery (SSRF) Sinks

- HTTP client calls with attacker-influenced URLs
- DNS resolution of attacker-controlled hostnames
- File retrieval from URLs (file://, gopher://, dict://)
- Import/include from URLs
- Webhook/callback registration with attacker-controlled URLs

| Language | Patterns |
|---|---|
| Java | `HttpURLConnection`, `HttpClient`, `RestTemplate`, `WebClient`, `URL.openStream()` |
| Python | `requests.*`, `urllib.*`, `httplib.*`, `aiohttp` |
| Go | `http.Get()`, `http.NewRequest()`, `net.Dial()` |
| C# | `HttpClient`, `WebRequest`, `WebClient` |
| Node.js | `axios`, `fetch`, `http.request()`, `got` |

---

## Authentication / Authorization Sinks

- Token validation with weak or missing signature verification
- JWT with `alg: none`, weak secrets, or key confusion
- Session fixation (accepting user-provided session identifiers)
- Missing authorization checks on state-changing operations
- IDOR (using user-supplied identifiers without ownership verification)
- Privilege escalation through role/permission manipulation
- OAuth misconfiguration (open redirects, token leakage)

---

## Cryptographic Sinks

- Hardcoded keys/secrets/passwords
- Weak algorithms (MD5, SHA1 for security purposes, DES, RC4)
- ECB mode usage
- Missing or predictable IV/nonce
- Key derivation without proper KDF (PBKDF2, bcrypt, scrypt, argon2)
- Custom cryptographic implementations

---

## Memory Safety Sinks (Native Code)

| Category | Patterns |
|---|---|
| Buffer operations | `strcpy`, `strcat`, `sprintf`, `gets`, `scanf` without limits |
| Memory allocation | `malloc`/`free` pairing errors, double free, use-after-free |
| Array access | Missing bounds checks, integer overflow in size calculations |
| Format strings | `printf(user_input)`, `syslog(user_input)` |
| Type operations | Unsafe casts, union type confusion, vtable corruption |
| Integer operations | Signed/unsigned confusion, truncation, overflow in arithmetic |

---

## XML Processing Sinks

- XXE: External entity processing enabled
- XML parsing without disabling DTDs
- XSLT processing with attacker-controlled stylesheets
- XPath injection in queries

| Language | Patterns |
|---|---|
| Java | `DocumentBuilderFactory` (without `setFeature` hardening), `SAXParser`, `XMLReader` |
| C# | `XmlDocument.Load()`, `XmlReader` (without prohibiting DTDs) |
| Python | `xml.etree`, `lxml` (with resolve_entities), `xml.sax` |
| Go | `xml.NewDecoder()` |

---

## Network / Protocol Sinks

- Raw socket operations with attacker-influenced data
- DNS rebinding vulnerable patterns
- Request smuggling (content-length / transfer-encoding conflicts)
- WebSocket message handling without origin validation
- Protocol downgrade opportunities

---

## Environment / Configuration Sinks

- Environment variable injection affecting execution
- Config file parsing leading to code execution
- `.env` file exposure
- Debug mode enabled in production
- Default credentials

---

## Usage Rules

1. **Never report a sink match as a finding.** Always trace from attacker input to the sink.
2. **Check for mitigations.** Sanitization, parameterization, sandboxing, or other defenses may neutralize the sink.
3. **Consider the trust model.** A `system()` call in a local dev tool is different from one in a network-facing service.
4. **Prioritize by reachability.** A sink in dead code or behind authentication is lower priority than one on an unauthenticated endpoint.
5. **Cross-reference with target class.** Some sinks are irrelevant for certain target classes (e.g., SQL injection in a kernel module).
