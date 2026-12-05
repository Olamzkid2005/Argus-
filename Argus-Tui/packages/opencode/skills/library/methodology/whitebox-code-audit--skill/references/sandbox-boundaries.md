# Sandbox Boundaries Reference

> Methodology for auditing sandbox implementations, isolation boundaries, and privilege separation.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Process sandboxes (seccomp, pledge, AppArmor, SELinux)
- Browser sandboxes (Chromium, Firefox)
- Container isolation (namespaces, cgroups, capabilities)
- VM isolation (hypervisor boundaries)
- Application-level sandboxes (WASM, Lua, V8 isolates)
- Language-level sandboxes (Java SecurityManager, .NET CAS)

---

## Core Concept

A sandbox restricts what a process/component can do. Sandbox vulnerabilities allow escaping these restrictions.

**Every sandbox has:**
- A policy (what's allowed/denied)
- An enforcement mechanism (how the policy is applied)
- A communication channel (how sandboxed code interacts with privileged code)
- An attack surface (what the sandboxed code can reach)

---

## Audit Methodology

### 1. Policy Analysis
- What is explicitly allowed? (Often more than necessary)
- Are there overly broad permissions?
- Can allowed operations be chained into unintended behavior?
- Are there escape hatches for debugging/development left enabled?

### 2. Enforcement Mechanism Analysis
- Is the enforcement complete? (All paths covered?)
- Can the enforcement be bypassed via race conditions?
- Does the enforcement handle edge cases (error paths, resource exhaustion)?
- Can the enforcement mechanism itself be attacked?

### 3. Communication Channel Analysis
- What IPC/API exists between sandbox and host?
- Does the host validate all messages from sandbox?
- Can message ordering/timing be exploited?
- Are there confused deputy opportunities?

### 4. Escape Techniques

**Common sandbox escape patterns:**
- **Syscall gaps:** Allowed syscalls that provide unintended capabilities
- **File descriptor leaks:** FDs inherited from parent that bypass restrictions
- **Shared memory abuse:** Shared mapping used to influence privileged process
- **Signal-based attacks:** Signals that affect privileged process behavior
- **TOCTOU in policy checks:** Race between permission check and operation
- **Namespace manipulation:** Creating new namespaces to reset restrictions

---

## Platform-Specific

### Linux Seccomp
- Allowed syscall audit (any syscall that enables file/network/process?)
- Architecture confusion (x86 vs x86_64 syscall numbers)
- Ptrace-based bypass if ptrace allowed
- `prctl` / `ioctl` with broad arguments allowed

### Browser Sandbox
See `browser.md` for detailed methodology.

### Container Escape
See `container-runtime.md` for detailed methodology.

### WASM Sandbox
- Host function import abuse
- Memory access beyond WASM linear memory
- Side channels (timing, cache)
- Host function implementation bugs

### Java SecurityManager (deprecated but still found)
- Reflection to bypass access checks
- ClassLoader manipulation
- Privileged code invocation via `AccessController.doPrivileged`
- Serialization-based bypass

---

## Key Questions

1. What is the sandbox policy? What operations are allowed?
2. How is the policy enforced? Can enforcement be bypassed?
3. What communication exists between sandbox and host?
4. Does the host trust messages from the sandbox?
5. Can allowed operations be chained into sandbox escape?
6. Are there inherited resources (FDs, mappings) that bypass the sandbox?
