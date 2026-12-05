# Serialization Reference

> Methodology for auditing serialization/deserialization attack surfaces across all platforms.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Core Risk

Deserialization of untrusted data is one of the most reliably exploitable vulnerability classes. It frequently leads to Remote Code Execution (RCE).

**Fundamental problem:** Deserializers reconstruct objects from data. If the data is attacker-controlled, the attacker controls which objects are created and what state they hold. Combined with "gadget" classes that perform dangerous operations during construction/destruction, this yields code execution.

---

## Platform-Specific Deserialization

### Java

**Dangerous APIs:**
- `ObjectInputStream.readObject()` — classic, most exploited
- `ObjectInputStream.readUnshared()`
- `XMLDecoder.readObject()`
- `XStream.fromXML()`
- `SnakeYAML.load()` (with full constructor)
- `Fastjson.parseObject()` (with autoType)
- `Jackson ObjectMapper` with `enableDefaultTyping()`
- `Hessian2Input.readObject()`

**Gadget chains (ysoserial):**
CommonsCollections1-7, CommonsBeanutils1, Spring1-2, ROME, C3P0, Hibernate1-2, JBossInterceptors1, Jdk7u21, URLDNS

**Detection:** Search for `readObject`, `readUnshared`, `fromXML`, `load()` on YAML, `parseObject` on JSON with type info. Check classpath for gadget libraries.

### .NET

**Dangerous APIs:**
- `BinaryFormatter.Deserialize()` — **always exploitable**
- `NetDataContractSerializer.ReadObject()`
- `SoapFormatter.Deserialize()`
- `LosFormatter.Deserialize()` — ViewState
- `ObjectStateFormatter.Deserialize()` — ViewState
- `JavaScriptSerializer` with `SimpleTypeResolver`
- `JsonConvert.DeserializeObject()` with `TypeNameHandling != None`
- `DataContractSerializer` with known types from untrusted source

**Gadget chains (ysoserial.net):**
TypeConfuseDelegate, PSObject, ObjectDataProvider, WindowsIdentity, ActivitySurrogateSelector, TextFormattingRunProperties

### Python

**Dangerous APIs:**
- `pickle.loads()` / `pickle.load()` — trivially exploitable
- `yaml.load()` without `Loader=SafeLoader`
- `marshal.loads()`
- `shelve.open()`
- `jsonpickle.decode()`
- `dill.loads()`

**Note:** Python pickle exploitation is straightforward — `__reduce__` method enables arbitrary code execution with minimal effort.

### Ruby

**Dangerous APIs:**
- `Marshal.load()`
- `YAML.load()` (Psych engine with permitted_classes)
- `ERB` template deserialization

### PHP

**Dangerous APIs:**
- `unserialize()` — magic methods (`__wakeup`, `__destruct`, `__toString`)
- POP chains through application classes

### Node.js

**Dangerous patterns:**
- `node-serialize` — `eval()` during deserialization
- `js-yaml` with custom tags
- Prototype pollution via JSON parsing → constructor/proto manipulation

---

## Finding Deserialization Vulnerabilities

### Step 1: Identify Entry Points

Where does serialized data enter the application?
- HTTP request bodies, cookies, headers
- WebSocket messages
- Message queue payloads
- Cache values (Redis, Memcached)
- Database BLOB columns
- File uploads
- ViewState (ASP.NET)
- Session storage
- Inter-service communication

### Step 2: Identify Deserializer

What deserializer processes the data?
- Check Content-Type handling
- Check magic bytes / format detection
- Trace data flow from entry to deserialization call

### Step 3: Assess Exploitability

- Is the deserializer inherently dangerous (BinaryFormatter, pickle)?
- What gadget libraries are available (on classpath / import path)?
- Are there allowlists/denylists on deserialized types?
- Can denylists be bypassed (new gadget chains, encoding tricks)?

---

## Serialization Format Indicators

| Format | Magic Bytes / Indicators |
|---|---|
| Java serialized | `AC ED 00 05` (hex) / `rO0AB` (base64) |
| .NET BinaryFormatter | `00 01 00 00 00 FF FF FF FF 01 00 00 00` |
| Python pickle | `\x80\x04\x95` (protocol 4) |
| PHP serialized | `O:4:"User":2:{...}` / `a:2:{...}` |
| YAML | `---` header, `!!python/object`, `!!ruby/object` |

---

## Mitigation Assessment

When mitigations exist, assess bypass potential:

| Mitigation | Bypass Potential |
|---|---|
| Type allowlist | Limited — unless allowlist includes gadget-capable types |
| Type denylist | High — new gadget chains regularly discovered |
| Integrity check (HMAC) | Low — unless key is leaked or weak |
| Input validation | Medium — depends on validation completeness |
| Different serializer | Depends — some "safe" serializers still have issues |

---

## Key Questions

1. Does the application deserialize any untrusted data?
2. Which serialization format and library is used?
3. Are there type restrictions on deserialization?
4. What gadget libraries exist in the dependency tree?
5. Can serialized data be injected through any input channel?
6. Are integrity checks (HMAC, signatures) applied to serialized data?
