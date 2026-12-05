# Browser / Sandbox Reference

> Methodology for auditing browsers, renderers, sandboxed environments, and IPC frameworks.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Browser engines (Chromium/Blink, WebKit, Gecko)
- Renderer processes, compositor, GPU process
- IPC frameworks (Mojo, IPDL)
- JavaScript engines (V8, SpiderMonkey, JavaScriptCore)
- Extension/plugin systems
- Electron applications (→ treated as browser + Node.js hybrid)

---

## Primary Vulnerability Classes

### 1. Sandbox Escape

- IPC message handling flaws in privileged (browser) process
- File system access from sandboxed renderer
- Mojo interface abuse (missing validation, type confusion)
- Broker process vulnerabilities (mediates privileged operations)

**Audit pattern:**
```
Renderer (compromised) → IPC message → Browser process handler
Check: Does handler validate ALL fields? Assume renderer is hostile.
```

### 2. Renderer Bugs

- V8 JIT compiler bugs (type confusion, bounds check elimination)
- DOM UAF (element freed while JS reference exists)
- CSS parser state corruption
- WebAssembly validation/compilation bugs

### 3. IPC Trust Violations

- Missing origin checks on IPC messages
- Confused deputy (privileged process acts on behalf of attacker via IPC)
- Message deserialization bugs (malformed IPC payloads)
- Race conditions in async IPC handlers

### 4. Origin/Site Isolation Bypass

- Cross-origin data leakage (Spectre-style, CORB bypass)
- Process-per-site isolation failures
- Navigation/redirect-based confusion
- Permissions policy bypass

### 5. Memory Corruption in Parsers

- HTML/CSS/SVG/MathML parsing (see `parsers.md`)
- Image decoders (PNG, JPEG, WebP, AVIF)
- Media codecs (H.264, VP8/9, AV1, Opus)
- Font parsers (TrueType, OpenType, WOFF)
- PDF rendering

---

## Chromium-Specific Audit Points

### Mojo IPC
- Every Mojo interface is a trust boundary
- Renderer-to-browser messages: assume renderer is compromised
- Check: Are all parameters validated? Are there TOCTOU issues?
- Check: Can interface be obtained by untrusted context?

### V8 Engine
- JIT optimization bugs: incorrect type assumptions, bounds check removal
- Turbofan/Maglev compiler: incorrect reduction, missing checks
- GC interaction: object moved/freed during operation
- ArrayBuffer/TypedArray: detachment during use

### Blink Renderer
- DOM lifecycle: element destruction while in use
- Layout/style recalculation triggers during callbacks
- Worker thread interaction with main thread DOM

---

## Electron-Specific Audit Points

- `nodeIntegration: true` → full RCE from XSS
- `contextIsolation: false` → prototype pollution to RCE
- `preload` scripts with excessive privilege
- `shell.openExternal()` with user-controlled URLs
- Custom protocol handlers with path traversal
- `webview` tag with insufficient restrictions
- IPC between renderer and main process without validation

---

## Sandbox Architecture Analysis

```
┌─────────────┐  IPC  ┌──────────────┐  syscalls  ┌────────┐
│  Renderer   │──────▶│   Browser    │───────────▶│   OS   │
│ (sandboxed) │       │ (privileged) │            │        │
└─────────────┘       └──────────────┘            └────────┘
      │                      │
      │ Restricted:          │ Full access:
      │ - No filesystem      │ - File system
      │ - No network (direct)│ - Network
      │ - Limited syscalls   │ - Processes
```

Audit each boundary crossing: What checks exist? What can be bypassed?

---

## Key Audit Questions

1. Can a compromised renderer escalate to browser process?
2. Can web content escape site isolation?
3. Can attacker-supplied content trigger memory corruption in parsers?
4. Can IPC messages be crafted to confuse the browser process?
5. Are extension APIs properly permission-gated?
6. Can navigation/redirect chains bypass security checks?
