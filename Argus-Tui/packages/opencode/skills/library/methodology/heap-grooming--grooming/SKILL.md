---
name: grooming
description: Use when identifying heap grooming primitives for exploit development - finding allocation/free control, shaping heap layout before overflow, and validating deterministic chunk positioning
---

# Heap Grooming Primitive

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Task

Find a reliable heap grooming primitive that will serve as the foundation for this exploit. The primitive must provide:

1. **Allocation Control:** Ability to allocate chunks of arbitrary (or at least controllable) size
2. **Lifespan Control:** Full control over when allocated chunks are freed
3. **Strategic Positioning:** Capability to free chunks and create holes in the heap before our target overflown chunk gets allocated

## Heap Layout Strategy

Typically, you want to allocate many chunks of the same size repeatedly until you exhaust the tcache/fastbin freelists. This forces the allocator to request fresh memory from the system via `mmap()` or `brk()`, giving you a clean, predictable region of memory where chunk positions are deterministic and not contaminated by previous allocations.

## Reliability & Validation

The layout doesn't need to be perfectly deterministic, but we must be scientific about validation. Test the grooming primitive repeatedly to verify the heap layout consistently aligns as expected. Develop tooling to debug and dump the heap state (chunk addresses, sizes, metadata) so you can empirically verify the layout during exploitation. Without instrumentation, you're flying blind.

The goal is to deterministically shape the heap layout so we can control what adjacency relationships exist when the overflow occurs.

## Deliverable

Identify the code path(s) that provide this grooming capability and explain how to trigger allocations/frees with controlled timing and sizing.
