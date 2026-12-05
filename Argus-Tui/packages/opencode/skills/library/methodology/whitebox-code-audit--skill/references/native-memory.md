# Native Memory-Safety Reference

> Methodology for auditing C/C++ and other memory-unsafe targets.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- C/C++ applications, libraries, daemons
- Parsers, codecs, protocol handlers
- Media libraries, image/video/audio processors
- Network protocol implementations
- FFI boundaries in otherwise safe languages (Rust unsafe, Go cgo, Python C extensions)

---

## Primary Vulnerability Classes

### 1. Heap Corruption

**Hunt for:**
- Use-after-free (UAF): object freed then accessed via dangling pointer
- Double free: same pointer freed twice
- Heap buffer overflow: writing past allocated buffer on heap
- Heap underflow: writing before allocated buffer start
- Heap metadata corruption via overflow into adjacent chunk headers

**Audit pattern:**
```
Allocation → [use] → Free → [dangling reference] → Use (UAF)
Allocation → Free → Free (double free)
Allocation(N) → Write(N+M) (overflow)
```

**Key questions:**
- Where are objects allocated and freed?
- Can an attacker trigger free while references remain?
- Are there callback/handler patterns where objects may be freed mid-operation?
- Does error handling properly clean up all references?

### 2. Stack Corruption

**Hunt for:**
- Stack buffer overflow via `strcpy`, `sprintf`, `gets`, unbounded `scanf`
- Stack buffer overflow via incorrect size calculations
- Format string vulnerabilities (`printf(user_input)`)
- Return address overwrite
- Stack canary bypass techniques

**Audit pattern:**
```
Stack buffer[N] → Copy(user_data, len > N) → overflow → overwrite return addr / saved regs
printf(user_controlled_string) → format string → arbitrary read/write
```

### 3. Integer Vulnerabilities

**Hunt for:**
- Integer overflow in size/length calculations
- Signed/unsigned confusion (negative length treated as large positive)
- Integer truncation (64-bit → 32-bit, 32-bit → 16-bit)
- Multiplication overflow in `malloc(count * size)` patterns
- Off-by-one errors in loop bounds

**Audit pattern:**
```
user_input (size) → arithmetic → allocation(result)
If arithmetic overflows: small allocation → large copy → heap overflow

user_input (signed int) → cast to unsigned → used as size/index
If negative: massive positive value → OOB access
```

### 4. Out-of-Bounds (OOB) Access

**Hunt for:**
- Array index without bounds checking
- Pointer arithmetic errors
- Off-by-one in loop termination
- Missing length validation before array/buffer access
- Negative index exploitation

### 5. Type Confusion

**Hunt for:**
- Unsafe casts between incompatible types
- Union type confusion (reading as wrong variant)
- C++ vtable corruption / virtual dispatch confusion
- Void pointer reinterpretation with wrong type
- Variant/tagged union without tag validation

### 6. Race Conditions

**Hunt for:**
- TOCTOU (time-of-check-to-time-of-use) in file operations
- Shared memory access without proper synchronization
- Lock ordering violations (deadlock → potential exploitation)
- Signal handler races (async-signal-unsafe functions)
- Multi-threaded object lifecycle races (object freed in one thread, used in another)
- Atomicity violations in state updates

**Audit pattern:**
```
Thread A: check(condition) → [context switch] → act(condition)
Thread B: [invalidate condition]
Result: Thread A acts on stale assumption
```

### 7. Lifetime / Ownership Bugs

**Hunt for:**
- Objects returned to caller after internal free
- Callback invocations after object destruction
- Iterator invalidation (modifying collection during iteration)
- Reference counting errors (inc/dec mismatch)
- Destructor ordering issues
- Smart pointer misuse (circular references, premature release)

---

## Parser-Specific Analysis

Parsers are the highest-value native targets. For any parser, audit:

1. **State machine correctness**: Can the parser be driven into an inconsistent state?
2. **Length handling**: Are all length fields validated before use?
3. **Nesting depth**: Is there a recursion limit? Can stack overflow be triggered?
4. **Malformed input**: What happens with truncated, overlapping, or contradictory fields?
5. **Encoding transitions**: Unicode normalization, charset confusion, multi-byte handling
6. **Error recovery**: Does error handling leave the parser in a corrupted state?

See `references/parsers.md` for detailed parser audit methodology.

---

## Memory Allocator Exploitation

Understanding the allocator is critical for exploitability assessment:

| Allocator | Key Exploitation Techniques |
|---|---|
| glibc ptmalloc2 | tcache poisoning, fastbin dup, unsorted bin attack, house of * techniques |
| jemalloc | Region-based exploitation, magazine corruption |
| Windows Heap | LFH exploitation, segment heap attacks |
| musl | Simplified heap exploitation |
| Custom allocators | Pool corruption, freelist manipulation |

### Key Questions

- Which allocator is in use?
- Are there exploit-friendly allocation patterns (allocate-free-reallocate)?
- Can attacker control allocation sizes to influence heap layout?
- Are there useful objects to overlap with (function pointers, vtables)?

---

## FFI Boundary Analysis

When auditing Rust/Go/Python/etc. code with native components:

1. **Unsafe blocks (Rust)**: Every `unsafe` block is a potential memory safety violation
2. **cgo (Go)**: C code called from Go doesn't benefit from Go's safety guarantees
3. **C extensions (Python)**: Reference counting errors, buffer handling, GIL assumptions
4. **JNI (Java)**: Memory management errors, type confusion, exception handling
5. **P/Invoke (.NET)**: Marshaling errors, buffer size mismatches, lifetime management

**Key question:** Does the FFI boundary correctly translate ownership, lifetime, and error semantics between the two languages?

---

## Exploitation Primitives

For each vulnerability found, assess what primitives it provides:

| Primitive | Enables |
|---|---|
| Arbitrary write | Code execution, control flow hijack |
| Controlled allocation | Heap feng shui, object overlap |
| Controlled free | UAF setup, tcache/fastbin manipulation |
| Type confusion | vtable hijack, fake object construction |
| Information leak | Bypassing ASLR/PIE/CFI for exploitation |

---

## Mitigation Bypass Considerations

Modern systems have mitigations. Assess which are present and whether they can be bypassed:

| Mitigation | Bypass Consideration |
|---|---|
| ASLR | Information leak to disclose base addresses |
| Stack canaries | Format string to leak canary, or find write that skips canary |
| NX/DEP | ROP/JOP chains, data-only attacks |
| CFI | CFI-compatible targets, counterfeit vtables |
| Fortify source | Only covers specific functions, not all buffer operations |
| Sandbox | Sandbox escape (see `sandbox-boundaries.md`) |

---

## Static Analysis Heuristics

When tracing code statically, prioritize:

1. All `malloc`/`calloc`/`realloc`/`free` call sites
2. All string copy operations (`strcpy`, `strncpy`, `memcpy`, `memmove`)
3. All user-controlled size/length values used in allocations or copies
4. All type casts, especially to/from `void*`
5. All signal handlers and their interaction with main execution
6. All mutex/lock acquisitions — check for consistent ordering
7. All error paths — verify cleanup matches success paths
