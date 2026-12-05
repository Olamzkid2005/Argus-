---
name: component-source-audit
description: "Identify a server-side component (library, firmware, CMS plugin, protocol implementation, file converter, IoT device, industrial controller), acquire its source, research vulnerabilities, and verify exploitability on a stend. Use when fingerprinting reveals a specific product+version and you need to go deeper than known-exploit checks: source audit for 0day, PoC writing for unproven CVEs, firmware extraction and analysis, CMS plugin code review. Dispatch as a background lane from web/recon/network-service-methodology when a component is identified."
---

# Component Deep-Dive

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

> This skill is a lens, not a boundary: it suggests where to look, never where to stop. Target behavior outranks any written pattern.

## Goal

Take an identified component from fingerprint to verified exploit — acquiring source, finding or building an exploit chain, and proving it on a stend.

## Signals (when to dispatch a lane to this skill)

- Fingerprinted a server-side library with version (wkhtmltopdf, ImageMagick, Ghostscript, libxml2, iText, PDFKit, Puppeteer, PhantomJS, FFmpeg, LibreOffice, Pandoc...)
- Identified a CMS plugin/theme/module with version (WordPress plugin, Drupal module, Joomla extension, Magento module...)
- Found an XML/JSON/YAML/serialization processor (Jackson, Fastjson, SnakeYAML, nokogiri, lxml, XStream, .NET BinaryFormatter...)
- Discovered an IoT device or industrial controller with model/firmware version (router, PLC, IP camera, smart switch, BMC, UPS...)
- Identified a protocol library or implementation (OpenSSL, libssh, custom protocol handler, MQTT broker, Modbus implementation...)
- Found a file conversion or processing endpoint (PDF generation, image resize, document conversion, video transcode, archive extraction...)
- Discovered a middleware or application server with version (Tomcat, JBoss, WebLogic, Jetty, Werkzeug, Gunicorn...)

## Mandatory steps

### 1. Exact identification

Confirm the product name, exact version, language/platform with at least two independent signals.

**Evidence sources by component type:**
- Web libraries: HTTP response headers (`Server`, `X-Powered-By`, `X-Generator`), HTML meta tags, error pages, PDF metadata (exiftool Creator/Producer), User-Agent from OAST callback
- CMS plugins: `/wp-content/plugins/<name>/readme.txt` (Stable tag), Drupal `.info.yml`, Joomla XML manifest, admin panel version display
- IoT/ICS devices: SNMP sysDescr (`1.3.6.1.2.1.1.1`), UPnP device description XML, web UI footer/about page, Nmap service scripts, FCC ID lookup
- Protocol libraries: banner strings, TLS certificate fields, protocol handshake quirks, version-specific behavioral differences
- Middleware: default error pages (Tomcat/JBoss), management console paths, specific HTTP headers

Record: product name, exact version string, evidence artifact path, confidence level.

**Extend with your own knowledge**: use your understanding of version fingerprinting techniques for the specific product. Search the web for `"<product>" version detection` when standard methods fail.

### 2. Known vulnerability search

Search systematically — do not skip sources:

1. **NVD/CVE**: `https://nvd.nist.gov/vuln/search?query=<product>+<version>` or `nvdlib` CLI
2. **ExploitDB / searchsploit**: `searchsploit <product> <version>`
3. **GitHub**: `https://github.com/search?q=<product>+<version>+exploit&type=repositories` and `https://poc-in-github.motber.net/`
4. **Vendor advisories**: product's security page, changelog for "security fix" entries
5. **Sploitus**: `https://sploitus.com/?query=<product>+<version>`
6. **Web search**: `"<product>" "<version>" CVE vulnerability exploit PoC writeup`
7. **For CMS plugins**: WPScan Vulnerability Database, Patchstack, Wordfence blog, Drupal security advisories
8. **For IoT/ICS**: ICS-CERT/CISA advisories, vendor security bulletins, Shodan host search for known-vulnerable firmware

**Decision branch:**
- CVE exists + public PoC works → **skip to step 6** (verify on stend)
- CVE exists + public PoC available but needs adaptation → **skip to step 5A**
- CVE exists + NO public PoC (advisory/patch diff only) → **proceed to step 3, then step 5B**
- No known CVE → **proceed to step 3, then step 5C or 5D**

### 3. Source acquisition

Obtain the source code or binary for the exact identified version. The goal is the **exact version** running on the target — not "latest".

Common sources (examples, not exhaustive):
- Package registries (PyPI, npm, Maven Central, NuGet, packagist, RubyGems) — most keep historical versions
- Git repos — tag or commit for the exact release
- CMS marketplaces (wordpress.org, drupal.org, extensions.joomla.org)
- Vendor download/support pages, FTP, S3 buckets with directory listing
- Wayback Machine snapshots of download pages for discontinued versions
- Docker images with version tags — extract filesystem layers
- Firmware update files from vendor sites, FCC ID filings
- The target itself — if the component is accessible (e.g., exposed .jar, plugin .zip via path traversal)

If source is unavailable: record as a constraint, note what was tried, proceed to step 5D (binary-only research).

**Extend with your own knowledge**: you may know acquisition methods specific to this product or ecosystem that are not listed here — use them. The table above is a starting checklist, not a boundary.

### 4. Decompilation / preparation (if needed)

If the source is not directly readable, decompile or disassemble to a level where you can trace data flow.

Common tools by format (use these or any equivalent you know):
- **Java**: jadx, CFR, Procyon, Fernflower
- **.NET**: ILSpy, dnSpyEx, dotPeek
- **Native binaries**: Ghidra, radare2, IDA, Binary Ninja
- **Python bytecode**: uncompyle6, decompyle3, pycdc
- **Firmware blobs**: binwalk, jefferson, ubi_reader
- **Obfuscated JS**: js-beautify, de4js, AST-based deobfuscators

**Before using any tool**: verify it is installed (`which <tool>`). If not, install it. Do not guess paths.

After decompilation, verify the output is usable: can you read function names, trace data flow, identify entry points? If decompilation quality is poor, try an alternative decompiler or a different approach entirely (dynamic analysis, emulation, behavioral observation).

**Extend with your own knowledge**: you may know specialized decompilers, analysis techniques, or approaches for this specific binary format that are more effective than the ones listed. Use them.

### 5. Vulnerability research (route to specialist skill)

Select the research approach based on what you have. **Do not reinvent the audit methodology — load the right specialist skill.**

#### 5A. CVE exists + public PoC needs adaptation

→ Load **`public-exploit-adaptation`** (`library/methodology/public-exploit-adaptation--public-exploits`)
- Use the adapt-compile-run pipeline: fix target IP/port/offsets, resolve dependencies, test locally first
- If the PoC is for a different version: adjust offsets, check if the vulnerable code path still exists in the target's version
- Skip to step 6 with the adapted PoC

#### 5B. CVE exists + no public PoC (advisory or patch diff only)

1. Acquire the patch diff: `git diff <vulnerable-tag> <fixed-tag>` or download both versions and diff
2. Identify the vulnerable code path from the diff — the fix reveals the bug
3. If source available:
   → Load **`code-audit-sast`** (`library/methodology/code-audit-sast--auditing-code-for-vulnerabilities`)
   — Focus Pass 3 (Hunt) on the specific code path the patch modifies
   — Work backward: the fix shows the sink, trace to find a reachable input
4. If binary only:
   → Load **`reverse-engineering-generic`** (`library/exploit-dev/reverse-engineering-generic--reverse-engineering`)
   — Diff the vulnerable and fixed binaries to locate the patched function
   — Decompile and analyze the pre-patch version of that function
5. Build a PoC that triggers the vulnerability in the pre-patch version
6. Record the PoC as artifact → proceed to step 6

#### 5C. No known CVE — 0day research on source code

→ Load **`code-audit-sast`** for the 4-pass audit loop (context → surface → hunt → verify)
→ Also consult **`zero-day-research`** (`library/methodology/zero-day-research--zero-day-research-skill`) for assumption-breaking methodology

**Route the hunt (Pass 3) based on component type:**

| Component type | Primary sinks to trace | Secondary checks |
|---|---|---|
| PDF/image/file processors | `file://` read, `http://` SSRF, shell exec, XXE in embedded XML | Temp file handling, symlink following, path traversal in output filenames |
| XML/JSON/YAML processors | External entity resolution (XXE), schema/DTD SSRF, deserialization gadgets, billion laughs | DTD caching, entity recursion limits, namespace confusion |
| CMS plugins | Direct SQL construction (no prepared statements), `unserialize`/`phar` triggers, missing `wp_verify_nonce`/capability checks, unrestricted file upload | Hook/filter abuse, REST API endpoint registration without `permission_callback`, stored XSS in admin-rendered fields |
| IoT firmware | `system()`/`popen()`/`execl()` with user input, `strcpy`/`sprintf` buffer overflows, hardcoded credentials, debug interfaces (telnet/UART) | Update mechanism MITM, firmware signing bypass, flash dump extraction |
| Protocol libraries | Buffer overflow in parsing, format string in logging, integer overflow in length fields, use-after-free in session handling | State machine violations, authentication bypass in handshake, downgrade attacks |
| Middleware/app servers | Deserialization endpoints, JNDI injection, expression language injection, management interface auth bypass, path traversal in static file serving | Default credentials, debug mode enabled, classloader manipulation |

**Extend with your own knowledge**: add sinks and patterns you know for the specific technology. Search the web for `"<product>" security research` and recent conference talks. Check if the component has a known bug class history (e.g., ImageMagick → delegate command injection, Fastjson → autoType bypass).

**Subagent parallelism**: the source audit MAY be dispatched to a child subagent while the parent lane prepares the verification stend (step 6).

#### 5D. No known CVE — 0day research on binary/firmware (no source)

→ For firmware: first load **`firmware-extraction-analysis`** (`library/iot-hardware/firmware-extraction-analysis--analyzing-firmware-images`) to extract filesystem and embedded binaries
→ Then load **`reverse-engineering-generic`** (`library/exploit-dev/reverse-engineering-generic--reverse-engineering`) for static + dynamic analysis
→ Apply **`zero-day-research`** methodology on the decompiled code
→ Focus on input handlers, protocol parsers, and CGI/web interface binaries
→ For ICS controllers: read-only analysis first — do NOT send crafted packets to production controllers without explicit ICS-specific authorization

#### 5E. CMS plugin with marketplace source (common fast path)

→ Download source from marketplace
→ Load **`code-audit-sast`** — CMS plugin source is typically readable (PHP/JS/Python)
→ Focus the hunt on the CMS platform's specific vulnerability patterns: unescaped SQL, unrestricted file operations, missing authorization/nonce checks, unsafe deserialization, stored XSS in admin contexts. **Use your own knowledge of the specific CMS platform's security model** — WordPress, Drupal, Joomla, and Magento each have distinct patterns, hooks, and security APIs.
→ Check plugin changelog for silently patched security fixes (version N-1 may be vulnerable)
→ Search web for `"<plugin-name>" vulnerability` and platform-specific advisory databases

### 6. Verification on stend

Create a minimal reproduction environment matching the target's identified version. The stend must run the **exact vulnerable version**, not latest.

Common approaches (adapt to your situation):
- Docker/docker-compose with the exact version pinned
- QEMU emulation for firmware and cross-architecture binaries
- Physical device in an isolated lab network (especially for IoT/ICS)
- Minimal harness app that exposes only the vulnerable code path
- Pre-built vulnerable labs if available (search `"<product>" vulnerable docker/lab`)
- For ICS controllers: **lab-only** with isolated simulator — NEVER production equipment

**Use your own knowledge** to build the most accurate stend: you may know that this product requires specific runtime dependencies, configuration, or environment variables to trigger the vulnerable code path.

**Verification procedure:**
1. Confirm the stend runs the exact vulnerable version (not a patched one)
2. Execute the exploit/PoC against the stend
3. Capture full evidence: request + response, command output, file contents, screenshots
4. Confirm the impact: RCE proven (show `id`/`whoami`), or file read (show `/etc/passwd` or equivalent), or SSRF (show internal response)
5. If the exploit fails on stend: debug, adjust, retry. Record what failed and why

**Extend with your own knowledge**: use your understanding of the component's runtime environment to build an accurate stend. Search for `"<product>" docker` or `"<product>" vulnerable lab` for pre-built environments.

### 7. Record in ledger

All evidence from this deep-dive MUST be returned to the root agent for ledger recording:

- **hypothesis**: "Component X version Y is vulnerable to Z via [code path / CVE]"
- **evidence (observation)**: fingerprint evidence from step 1 — how the component was identified
- **evidence (reproduction)**: stend exploit output from step 6 — request/response/command output
- **evidence (impact)**: demonstrated capability — RCE / file read / SSRF / auth bypass / etc.
- **verdict**: confirmed with full three-role evidence chain

If the deep-dive found NO vulnerability: record as a `killed` hypothesis with reason documenting what was searched and tried. This is valuable information — not a failure.

### Default credentials check

For any component with an admin/management interface (CMS admin panels, IoT device web UIs, middleware consoles, ICS HMIs), check default credentials at any point during the investigation:

- https://default-password.info/
- https://cirt.net/passwords/
- https://www.passwordsdatabase.com/
- https://github.com/ihebski/DefaultCreds-cheat-sheet
- Your own knowledge of default credentials for the identified product

## Completion criteria

1. Component exactly identified (product + version + evidence)
2. Known CVE/advisory search completed across all sources and documented
3. Source or binary obtained (or unavailability documented with what was tried)
4. Vulnerability research completed via the appropriate specialist skill
5. Exploit/PoC built or adapted (or "no exploitable path found" documented)
6. Verification on stend completed with artifacts (or stend infeasibility documented)
7. All evidence returned to root for ledger recording

## Related skills (loaded by this skill, not duplicated)

- **`public-exploit-adaptation`** — step 5A: adapt known PoC to target
- **`code-audit-sast`** — step 5B/5C/5E: 4-pass source code audit loop
- **`zero-day-research`** — step 5C/5D: assumption-breaking 0day methodology
- **`reverse-engineering-generic`** — step 5B/5D: decompilation and binary analysis
- **`firmware-extraction-analysis`** — step 5D: firmware extraction and embedded binary analysis
- **`vuln-research-workflow`** — step 2: CVE lookup and PoC search pipeline
