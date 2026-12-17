# Configuration

Argus reads configuration from two YAML files and from the process environment.
The interactive `/config` overlay edits the two files with the same resolution
rules the runtime enforces, so what the overlay shows is what the enforcer reads.

## Sources

| Source | Path | Used for |
| --- | --- | --- |
| User config | `~/.argus/config.yaml` (under `ARGUS_DATA_DIR` when set) | All settings |
| Project config | `<project>/argus.config.yaml` | All settings |
| Environment | `ARGUS_*` | Feature flags, scope, git-host policy |
| CLI flags | `--enable-<feature>` | Feature flags only |

Paths are resolved by `Argus-Tui/packages/opencode/src/argus/config/paths.ts`;
`ARGUS_DATA_DIR` moves the user copy, which is what the tests and a portable
install use.

## Precedence

Precedence is per key, never per file. A partial project file cannot erase a
user setting it does not mention.

| Setting group | Highest → lowest |
| --- | --- |
| Feature flags (`features.*`) | CLI flag → `ARGUS_FEATURE_*` → project → user → built-in default |
| Scope (`security.scope.*`) | environment (`ARGUS_SCOPE_MODE`, `ARGUS_ALLOWED_TARGETS`, `ARGUS_BLOCKED_TARGETS`) → project → user → default |
| Git-host policy (`security.scope.git_host_policy`) | environment (`ARGUS_GIT_HOST_POLICY`) → project → user → default |
| Evidence (`evidence.*`) | project → user → schema default |
| Storage (`storage.encryption.enabled`) | project → user → default |
| Approval gates (`features.approval_gates`) | CLI → env → project → user → default |

Evidence settings have no environment or CLI override; that is deliberate, so
`capture_har` and `capture_video` cannot be switched on for a run by accident
from a shell.

A file that exists but cannot be parsed is **fail-closed**: the scope resolves
to `allowlist` with an empty allowlist and target confirmation required
(`configuration_state: "fail_closed"`). A later valid file, or a later
environment variable, must not reopen a decision that a broken security config
already closed — the operator has to fix or remove the file.

## Interactive overlay

`/config` opens the overlay; `/config <query>` pre-filters it and
`/config --cli` keeps the plain text listing. `ctrl+left` / `ctrl+right`
switch between user and project scope, so a value can be written to the file
that is meant to own it.

Security-sensitive settings (scope mode, allow/blocked targets, git-host
policy, approval gates, encryption) require a second confirmation when the
change would remove a guardrail. That decision is made from the actual values,
not from list lengths:

- any target added to the allowlist broadens authorization, including a
  same-size replacement, and an allowlist emptied in `allowlist` mode disables
  enforcement entirely;
- removing any entry from the blocked list weakens the denylist, including a
  same-size replacement;
- `open` is weaker than `warn`, which is weaker than `allowlist`;
- `allow_all` is weaker than `allowlist` for git hosts;
- turning approval gates or encryption off is a weakening.

Saves are atomic (a temporary file created with `O_EXCL` and renamed into
place), never follow a symlinked destination, and the user file is written
`0600` in a `0700` directory. The overlay re-reads the value it wrote before it
reports success, and only then refreshes the in-process caches.

## What a setting actually controls

| Setting | Production consumer |
| --- | --- |
| `features.*` | `FeatureFlags` (autonomous profile, LLM analysis, approval gates) |
| `features.spec_self_learning` | Python workers' `SPEC_SELF_LEARNING` flag — resolved value is passed as `ARGUS_FF_SPEC_SELF_LEARNING` on worker spawn; an inherited `ARGUS_FF_SPEC_SELF_LEARNING` seeds the default until a config file sets it |
| `features.incremental_intelligence` | Python workers' `INCREMENTAL_INTELLIGENCE` flag — resolved value is passed as `ARGUS_FF_INCREMENTAL_INTELLIGENCE` on worker spawn; an inherited `ARGUS_FF_INCREMENTAL_INTELLIGENCE` seeds the default until a config file sets it. New intelligence records are accumulated from SPEC-verified discoveries, so turning `features.spec_self_learning` off still allows recall of existing intelligence but stops new collection |
| `evidence.capture_threshold` | `EvidenceCollector.shouldCapture()` — gates evidence capture in `verify.ts` and every browser verifier |
| `evidence.capture_video` | `EvidenceCollector.capturesVideo` → Playwright `recordVideo` → `EvidenceCollector.saveVideo()` |
| `evidence.capture_har` | `EvidenceCollector.capturesHar` → Playwright `recordHar` |
| `evidence.retention_days`, `max_engagement_size_mb` | Evidence storage limits and pruning |
| `security.scope.mode`, `allowed_targets`, `blocked_targets` | `TargetValidator` in TypeScript, forwarded to the Python worker as `ARGUS_SCOPE_MODE`, `ARGUS_ALLOWED_TARGETS`, `ARGUS_BLOCKED_TARGETS` |
| `security.scope.git_host_policy` | `TargetValidator.isGitHostAllowed()` in TypeScript, forwarded to the Python worker as `ARGUS_GIT_HOST_POLICY` / `ARGUS_ALLOWED_GIT_HOSTS` |
| `storage.encryption.enabled` | `EngagementStore.syncEncryptionFromConfig()` — the authoritative encryption switch |

There are no settings in the overlay that have no consumer.

## Cross-runtime git-host policy (contract and remaining limitation)

The TypeScript runtime and the Python worker enforce git-host policy separately:

- **TypeScript**: `TargetValidator.isGitHostAllowed()` reads
  `security.scope.git_host_policy` from the resolved config.
- **Python**: `GitSSRFConfig.from_config()` reads
  `argus-workers/config/argus_config.yaml` (`security.git_host_policy`,
  `security.allowed_git_hosts`).

The two files are deliberately not the same file, so the contract is an
environment hand-off rather than a shared file:

1. `scopeEnvironment()` puts the TypeScript-resolved policy into the worker
   environment as `ARGUS_GIT_HOST_POLICY` (`allowlist` | `allow_all`) and
   `ARGUS_ALLOWED_GIT_HOSTS` (comma-separated, always present, possibly empty).
2. `GitSSRFConfig.from_config()` treats the **presence** of
   `ARGUS_GIT_HOST_POLICY` as "an explicit policy was forwarded": the forwarded
   value wins over the worker YAML, and an empty `ARGUS_ALLOWED_GIT_HOSTS`
   means curated defaults only instead of falling back to YAML hosts.
3. `build_tool_process_env()` keeps those variables, including their empty
   values, across nested tool subprocesses.

**Limitation, stated explicitly:** a worker started outside this environment
hand-off (a bare `celery` worker, or a tool launched by hand) still enforces
`argus-workers/config/argus_config.yaml`. Changing the policy in `/config`
updates TypeScript enforcement and every worker Argus spawns itself; it does
not rewrite that Python YAML, so parity is per-run, not global. Making it global
would need a deliberate config-sync contract (for example the worker reading the
same resolved file), which has not been implemented and is not claimed here.
