# Parsers / Protocol Handlers Reference

> Methodology for auditing parsers, codec implementations, and protocol handlers.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- File format parsers (image, video, audio, document, archive)
- Network protocol parsers (HTTP, DNS, TLS, SSH, MQTT)
- Data format parsers (JSON, XML, YAML, CSV, protobuf)
- Language parsers (compilers, interpreters, template engines)
- Configuration parsers
- Binary protocol handlers

---

## Why Parsers Are High-Value Targets

Parsers operate at the boundary between untrusted input and trusted internal state. Every parser converts raw bytes into structured data — a fundamentally dangerous operation.

**Parser bugs provide:**
- Direct code execution (memory corruption in native parsers)
- State confusion (logic bugs in managed-language parsers)

---

## Universal Parser Audit Methodology

### 1. Input Model Analysis

- What is the format specification?
- What are the length/size fields? How are they validated?
- What is the nesting/recursion structure? Are there depth limits?
- What are the encoding rules? (UTF-8, base64, hex, binary)
- What are optional vs required fields?
- What are the valid value ranges?

### 2. State Machine Analysis

For stateful parsers:
- Map all parser states and valid transitions
- Can invalid transitions be forced?
- Does the parser recover correctly from errors?
- Can error recovery leave the parser in an inconsistent state?
- Are there re-entrant parsing paths?

### 3. Length / Size Handling

The most common source of parser vulnerabilities:
- Are all length fields validated before use as allocation size?
- Can integer overflow occur in length calculations?
- What happens with zero-length fields?
- What happens with maximum-value length fields?
- Are nested length fields (length of a field containing length fields) handled correctly?
- Is total message size validated before parsing begins?

### 4. Nesting and Recursion

- Is recursion depth limited?
- Can stack overflow be triggered via deep nesting?
- Are there circular reference possibilities?
- Does nested parsing allocate memory proportional to depth?

### 5. Encoding Transitions

- Multi-byte character handling (UTF-8 overlong encoding, surrogate pairs)
- Charset detection and switching mid-stream
- Escape sequence processing (backslash, HTML entities, URL encoding)
- Null byte handling (C string termination vs. counted strings)
- Normalization differences (Unicode NFC/NFD/NFKC/NFKD)

### 6. Error Handling

- Does error recovery skip the right amount of data?
- Can error recovery be tricked into misaligning the parser?
- Are partial results properly cleaned up on error?
- Do error messages leak internal state?

---

## Format-Specific Heuristics

### Image Parsers (PNG, JPEG, WebP, SVG, TIFF)

- Chunk/segment length validation
- Color space / pixel format confusion (bits-per-pixel × dimensions overflow)
- ICC profile parsing
- EXIF/metadata parsing (nested TIFF structures)
- Progressive/interlaced decoding state
- SVG: embedded scripts, external references, XXE

### Archive Parsers (ZIP, TAR, GZIP, 7z)

- **Zip Slip**: Path traversal via `../` in archived filenames
- Symlink extraction (symlink pointing outside extraction directory)
- Overlapping file entries
- Archive-in-archive (recursive extraction without depth limits)

### Protocol Parsers (HTTP, DNS, TLS)

- Content-Length vs Transfer-Encoding conflicts (request smuggling)
- DNS label compression pointer loops
- TLS extension parsing: length validation, unknown extension handling
- Protocol version negotiation: downgrade attacks

### Language/Template Parsers

- Template injection: user input interpreted as template code
- Expression injection: user input in expression evaluation context
- Code injection via dynamic compilation/evaluation
- AST manipulation via crafted input

---

## Differential Parsing

When multiple parsers process the same data (common in proxy chains, WAFs, microservices):

- **Parser A accepts, Parser B rejects** → bypass Parser B's validation via Parser A
- **Both accept but interpret differently** → smuggling, confusion attacks
- **Normalization differences** → path traversal, encoding bypass

**Key audit:** Identify all points where the same data is parsed by different implementations and check for interpretation differences.

---

## Fuzzing Guidance

When dynamic testing is possible:
- Generate malformed inputs targeting length fields, nesting, encoding
- Mutate valid inputs (bit flips, field truncation, field duplication)
- Use grammar-based fuzzing for structured formats
- Monitor for: crashes, assertion failures, unexpected memory writes
- Use sanitizers (ASan, MSan, UBSan) when available

---

## Key Questions

1. What input formats does this code parse?
2. Are all length/size fields validated before use?
3. Is recursion depth bounded?
4. How does the parser handle malformed or truncated input?
5. Are there multiple parsers that must agree on interpretation?
6. Can parser errors leave the system in an exploitable state?
