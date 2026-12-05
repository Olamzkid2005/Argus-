# Systems / Kernel Reference

> Methodology for auditing OS kernels, drivers, kernel modules, and hypervisors.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Linux kernel, Windows kernel, macOS/XNU kernel
- Device drivers (network, storage, USB, GPU)
- Kernel modules (filesystems, crypto, networking)
- Hypervisors (KVM, Xen, Hyper-V components)

---

## Primary Vulnerability Classes

### 1. Use-After-Free (UAF)

- Object freed while reference exists in another subsystem
- RCU misuse (access after grace period without reference)
- Callback races (handler invoked after parent object freed)
- Refcount inc/dec imbalance on error paths

### 2. Race Conditions

- TOCTOU in permission/capability checks
- Double-fetch from userspace (re-reading user memory after validation)
- Lock ordering violations between subsystems
- Signal delivery races
- Missing locks on shared state

**Double-fetch pattern:**
```
copy_from_user(kbuf, uptr)  → validate(kbuf) → copy_from_user(kbuf, uptr)
Attacker modifies *uptr between fetches → bypasses validation
```

### 3. Integer Overflow

- Size calculations in kmalloc/vmalloc/kzalloc
- Userspace length fields used in arithmetic before allocation
- Signed/unsigned confusion in ioctl arguments
- Missing struct_size()/array_size() helpers

### 4. Privilege Escalation

- Capability check bypass, namespace boundary violations
- Credential manipulation (struct cred), setuid logic errors
- Permission check vs actual operation inconsistency

---

## Attack Surfaces

### Syscalls
- Direct userspace → kernel boundary. Audit argument validation, flag combinations, compat handling.

### ioctl Handlers
- Highest-value driver target. Complex command dispatch, often insufficient validation.
- Check size validation per command, pointer validation, permission checks.

### procfs / sysfs / debugfs
- Read: info disclosure. Write: command injection, buffer overflow, integer parsing.
- debugfs often left enabled with overly permissive access.

### Netlink / Netfilter
- Message parsing, length validation, attribute parsing, capability checks.

### Filesystem Implementations
- Crafted filesystem images, inode/dentry races, extended attribute handling.

### Network Stack
- Packet parsing, protocol state machines, fragmentation, socket races.

---

## Key Functions to Audit

| Function | Risk |
|---|---|
| `copy_from_user`/`copy_to_user` | Info leak, double fetch |
| `kmalloc`/`kfree`/`kzalloc` | UAF, double free |
| `get_user`/`put_user` | Type confusion |
| `rcu_read_lock`/`rcu_dereference` | RCU correctness |
| `mutex_lock`/`spin_lock` | Synchronization |
| `kref_get`/`kref_put` | Refcount balance |
| `capable()`/`ns_capable()` | Privilege checks |

---

## Exploitation Techniques

- **Object reuse after free:** Free target with function pointer → spray same-size objects → trigger use → hijack control flow
- **Refcount manipulation:** Find inc/dec imbalance → decrement to zero while reference exists → UAF
- **Namespace escape:** Find cross-namespace operation → verify check → TOCTOU between check and operation

## Audit Workflow

1. Identify attack surface (syscalls, ioctls, interfaces)
2. Trace userspace data into kernel processing
3. Check every userspace value is validated before use
4. Analyze concurrency and locking
5. Review all error paths for proper cleanup
6. Check lifetime/refcount management
7. Assess reachability by unprivileged users / containers
