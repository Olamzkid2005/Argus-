# Zword — optional static-analysis backend for REA

[Zword](https://github.com/sai2fast/zword) is a fast whole-binary decompiler
written in Rust: function discovery, typed C pseudocode, cross-references,
strings and binary diffing, with every answer pinned to the original
instruction bytes.

Argus integrates it as an **optional analysis backend**, not as a replacement
for anything it already does. REA (the reverse-engineering/assessment agent)
stays the orchestrator; Zword is one more engine it may choose.

> **Zword is optional.** Nothing in an assessment depends on it. If Zword is
> missing, disabled, or the sample is over budget, its tools report themselves
> unavailable through the existing registry and REA keeps using the OpenCROW
> reversing toolbox — angr and claripy, Capstone and Unicorn, Ghidra headless,
> radare2/r2pipe and Qiling.

## What Zword adds

| Capability | Existing Argus tools | Zword |
|---|---|---|
| Whole-binary function sweep | Ghidra headless / radare2 (minutes, GBs of RAM) | every function in seconds, tens of MB |
| Typed pseudocode with byte provenance | Ghidra, radare2 | one call, per-instruction source bytes |
| Callers / callees / cross-references | r2, Ghidra scripts | first-class commands |
| String → referencing function | r2, angr scripts | one call |
| Two-version binary diff | manual re-analysis | `diff`, changed/added/removed functions |
| Symbolic execution, emulation, tracing | angr, claripy, Qiling, Unicorn | not offered — stays with Argus |

Zword does **not** do dynamic analysis, patching or debugging inside this
integration, and those capabilities are deliberately not exposed.

## How REA uses it

The I/O contract is one worker tool family, registered like every other tool:

| Tool | Purpose |
|---|---|
| `zword_import_artifact` | Import an approved binary into Zword's store |
| `zword_inspect_artifact` | Identify format, architecture and entry point |
| `zword_find_function` | Locate functions |
| `zword_decompile` | Recover readable pseudocode with byte evidence |
| `zword_callers` | Trace callers |
| `zword_callees` | Trace callees |
| `zword_xrefs` | Resolve cross-references |
| `zword_find_string` | Locate strings and their references |
| `zword_diff_binaries` | Compare two authorised versions |

They are ordinary declarative tools (`argus-workers/tools/definitions/zword_*.yaml`)
executed through one adapter script (`argus-workers/tools/scripts/zword_shim.py`).
There is no second tool registry, no parallel agent, and no second evidence
store.

**Backend selection.** `tools/zword_backend.select_backend()` is the documented
policy, and every call records its decision and reason in the analysis
provenance:

- **Zword is preferred** for static whole-binary questions: identity, function
  discovery, pseudocode, references and version diffing. It answers them in
  seconds with original-byte evidence.
- **Existing tools answer everything else**: symbolic execution, emulation,
  dynamic tracing, patching, and any manual reversing work.
- **Existing tools are the fallback** whenever Zword is absent, disabled by
  `ARGUS_ZWORD_DISABLED`, or the sample is larger than
  `ARGUS_ZWORD_MAX_BYTES`.

Typical flows:

1. **New native binary** — `zword_inspect_artifact` for format/architecture,
   then `zword_find_function` / `zword_find_string` to find the interesting
   code, and angr, Ghidra or radare2 when the question needs depth.
2. **Suspicious function** — `zword_decompile` with `zword_callers` for the
   pseudocode and instruction bytes, then the existing symbolic-execution or
   emulation tools to prove behaviour.
3. **Software update** — import both builds and run `zword_diff_binaries`, then
   investigate only the newly introduced or changed functions.

Whole-binary analysis is never swept automatically over every binary in an
engagement: it is selected per artifact, against the objective and the budget.

## Installing Zword

Zword is a separate tool with its own release process. Follow
[its installation guide](https://github.com/sai2fast/zword/blob/main/docs/install.md).
Two options:

**Prebuilt archive** (no compiler needed). Download the archive for your
platform from the Zword releases, verify its SHA-256, and extract it:

```sh
mkdir -p ~/.local/share/argus-zword/bin
tar -xzf zword-vX.Y.Z-<target>.tar.gz -C /tmp
install -m 755 /tmp/zword-vX.Y.Z-<target>/zword     ~/.local/share/argus-zword/bin/
install -m 755 /tmp/zword-vX.Y.Z-<target>/zword-mcp ~/.local/share/argus-zword/bin/
```

**From source** (Rust 1.98 or newer):

```sh
git clone https://github.com/sai2fast/zword /tmp/zword-src
cd /tmp/zword-src && git checkout <commit>
cargo install --locked --path . --bin zword --bin zword-mcp \
  --root ~/.local/share/argus-zword/bin
```

Do not build Zword inside the Argus repository. Keep it in a user-owned
directory so Argus never depends on it at build time.

## Configuring it

Point Argus at the install directory — either on `PATH`, or through the
existing extra-PATH mechanism, or explicitly:

```sh
export ARGUS_EXTRA_PATH="$HOME/.local/share/argus-zword/bin"   # or
export ARGUS_ZWORD_BIN="$HOME/.local/share/argus-zword/bin/zword"
export ARGUS_ZWORD_MCP_BIN="$HOME/.local/share/argus-zword/bin/zword-mcp"
```

All three work on their own. The resolution contract is one table,
`DECLARED_BINARY_ENV_OVERRIDES` in `argus-workers/tools/tool_utils.py` (mirrored
by `DECLARED_DEPENDENCY_ENV_OVERRIDES` in
`Argus-Tui/packages/opencode/src/tool/argus-tools.ts`), and every gate reads it:

1. `ARGUS_ZWORD_BIN`, when set, must name an executable file — otherwise Zword
   is reported unavailable. A bad override never falls back to a different
   build on `PATH`.
2. Otherwise the search path is `ARGUS_EXTRA_PATH` followed by the inherited
   `PATH` (the same order the worker resolves with).

That single answer is used by the Zword adapter, the declarative registry (and
so the MCP server's `list_tools` and `call_tool`), the worker's launch check,
the native TUI runner and the doctor. An explicit `ARGUS_ZWORD_BIN` therefore
produces the same verdict everywhere: a healthy adapter and nine tools the
planner will actually schedule.

| Variable | Meaning | Default |
|---|---|---|
| `ARGUS_ZWORD_BIN` | absolute path to `zword` | resolved on (augmented) `PATH` |
| `ARGUS_ZWORD_MCP_BIN` | absolute path to `zword-mcp` (reported only) | resolved on `PATH` |
| `ARGUS_ZWORD_DISABLED` | `1`/`true` disables the backend | unset |
| `ARGUS_ZWORD_STORE` | Zword's index/artifact store | `<ARGUS_DATA_DIR>/zword/store` |
| `ARGUS_ZWORD_IMPORT_ROOT` | the only directory samples are read from | `<ARGUS_DATA_DIR>/zword/imports` |
| `ARGUS_ZWORD_EVIDENCE_DIR` | analysis records and pseudocode | `<ARGUS_DATA_DIR>/zword/evidence` |
| `ARGUS_ZWORD_MAX_BYTES` | largest accepted sample | `268435456` (256 MiB) |
| `ARGUS_ZWORD_TIMEOUT` | seconds per Zword invocation | `300` |
| `ARGUS_ZWORD_COMMIT` | upstream commit of the build, recorded in evidence | unset |

`ARGUS_DATA_DIR` (default `~/.argus`) is the same root the rest of Argus uses.
No developer-machine paths are baked into the repository.

## Verifying availability

```sh
argus doctor            # "Zword (optional)" line: PASS with version, or WARN
python3 argus-workers/tools/scripts/zword_shim.py --op availability
```

Both report the resolved binary, its version, the MCP binary, the import root
and the configured limits. A missing Zword is a **WARN**, never a failure: the
doctor exists to describe the machine, not to make an optional engine
mandatory.

## Disabling it

Three equivalent ways:

```sh
export ARGUS_ZWORD_DISABLED=1          # runtime switch, recommended
# or remove the binary / its PATH entry
# or disable the individual zword_* tools in the worker tool config
```

With any of these, the nine tools report themselves unavailable with an
explicit reason and the rest of the assessment is untouched.

## Evidence and security properties

Every Zword analysis records, in the result and on disk under
`ARGUS_ZWORD_EVIDENCE_DIR`:

- binary SHA-256, name and size;
- the Zword version, resolved binary and (when set) the upstream commit;
- the operation, its status, the UTC timestamp and the engagement;
- the original function names/addresses and instruction-byte evidence Zword
  returned;
- references to any saved pseudocode, each with its own SHA-256.

The record is written as `analysis_record` plus `decompilation` artifact refs
in the same `{path, sha256, type, size_bytes}` shape Argus's evidence collector
already accepts, so the existing custody code decides when a package is
created. Decompiler output is **never** promoted straight to a confirmed
vulnerability: the parser turns it into
`reverse_engineering_observation` rows at the registry's `CANDIDATE`
confidence tier, informational severity, which then follow the normal finding
verification lifecycle.

Engagement scope still applies. The registry's `target` parameter carries the
sample path, and the worker's scope gate treats it exactly like the existing
path-only tools (`semgrep`, `gitleaks`, `trivy`): in an `allowlist`/`enforce`
engagement the path must be authorized like any other target, and the import
directory is never a way around that. Approval and action policy are unchanged —
Zword is read-only, so it never needs an execution approval, and it never grants
one.

Guardrails:

- samples are only read from the operator-owned import directory, after
  `realpath` containment checks (`..` and symlink escapes are refused), a
  regular-file check and a size cap;
- imports are copied, content-addressed and made read-only; the original file
  is never handed to Zword;
- Zword runs as a subprocess with a list argv (no shell), a per-call timeout
  and no stdin;
- Zword never executes the sample, and this integration exposes no patching,
  debugging or state-modifying operations;
- budget and relevance decide whether a binary is analysed at all.

## Tests

```sh
cd argus-workers && pytest tests/test_zword_backend.py tests/test_zword_parser.py -q
```

The suite needs no Zword installation: a small fake executable stands in for
the real CLI, so availability detection, successful import, function discovery
and decompilation parsing, cross-reference and diff handling, malformed and
truncated answers, timeouts, process failures, missing installations, refused
paths, evidence provenance and engagement association, registry fallback and
the parser's confidence tier are all covered deterministically.
