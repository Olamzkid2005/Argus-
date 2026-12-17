# W1.2 workstream report — auth wrappers and transport

- Date: 2026-12-17
- Branch: `feat/vulnbank-gap-closure`
- Worktree: `.worktrees/vulnbank-gap-closure`
- Workstream: W1.2
- Status: implementation and focused checks complete; independent code review completed 2026-12-18; live lab check still pending. Committed on the branch; not pushed.

## Reuse audit

- `agent/auth_sessions.py` stays the identity-scoped session authority. It now holds one process-wide store per engagement so a wrapper tool and the agent loop in the same process share it, and it publishes/retracts subprocess credentials through the existing `agent/auth_env.py`.
- `agent/auth_checkpoint.py` stays the encrypted cross-process/retry store. Checkpoints now carry an identity label so two accounts in one engagement never load each other's session.
- `agent/auth_env.py` stays the only subprocess credential transport. It still never writes `os.environ`; credentials travel only in the child-only overlay.
- `agent/react_agent.py` (`make_auth_tool`, `set_auth_context`) and the AbstractTool wrappers `tools/login.py` / `tools/register.py` now use the same persistence helper instead of one path discarding the returned `AuthContext`.
- Scope checks, egress policy, approval checks, the engagement binding from W1.1, and redaction helpers were left unchanged.

## Changes

### Wrappers no longer discard `_auth_ctx`

- `tools/login.py`: runs login, keeps the live `requests.Session` on success, persists the returned `AuthContext` under its authenticated email, and closes the session on failure. Identity is taken from the authenticated context, not an arbitrary label.
- `tools/register.py`: same persistence for the generated account; failed registration persists nothing.
- `agent/tools/register_tool.py`: after registration, captures a token-cookie session as a Bearer `authorization` value so token-based APIs can use the registered identity through header transport.

### Shared persistence helper

- `agent/auth_sessions.py`: added `get_engagement_sessions`, `clear_engagement_sessions`, `persist_auth_context`, and lazy publish/expire hooks.
- `persist_auth_context` ignores unauthenticated contexts, stores the context in the engagement/identity store, publishes the identity-scoped subprocess env, and only saves an encrypted checkpoint when `AUTH_CHECKPOINT_KEY`, `DATABASE_URL` are set and the run is not local mode.
- `EngagementAuthSessions.store` / `verify` publish the current context to `auth_env`; `invalidate` and failed verification mark the transport expired; `release` clears that engagement's transport entries.

### Subprocess auth transport

- `AUTH_ENV_TOOLS` now covers the definition names the runners actually dispatch:
  - `llm_polyglot`, `sqli_polyglot`, `llm_exploit_sample`, `request_surface`, `sqlmap` (+ shim aliases) for the `request_surface` shims.
  - `playwright-xss` (+ script/legacy aliases) for `ARGUS_AUTH_HEADERS` / `ARGUS_AUTH_COOKIES` / `ARGUS_AUTH_BEARER`.
  - `api-spec` and `graphql` (both run `api_spec_scan.py`) for `ARGUS_API_AUTH_HEADER`.
- `auth_env.register_context` is the single adapter turning an `AuthContext` into transport variables (cookies, cookies-as-header, bearer/authorization, CSRF).
- `ARGUS_API_AUTH_HEADER` is derived as one `Authorization: <value>` line from the same identity's session.
- `auth_env.hydrate_from_checkpoints` loads encrypted identity-scoped checkpoints into a process at the transport boundary.

### Expired sessions pause instead of continuing anonymously

- `auth_env` tracks expired `(engagement, identity)` keys. `env_for` and `env_for_invocation` raise `AuthExpiredError` for an expired session instead of returning stale credentials or an empty overlay.
- `agent/react_agent.py`: `auth_context_for` raises `AuthExpiredError` for an expired scoped session; the `web_scanner` closure returns a failure result instead of running unauthenticated; the tool runner closure propagates the expiry error.
- `mcp_server.py`: a tool call for an expired identity returns a failure result **before** spawning the child. After a successful `login` / `register` call it hydrates the parent's auth env from that engagement's checkpoints; before an auth-consuming call it hydrates when the named identity is not yet known.

### Identity-scoped checkpoints

- `save_auth_checkpoint(engagement_id, ctx, identity=None)` stores an encrypted `_identity` label (defaults to the context email).
- `load_auth_checkpoint(engagement_id, identity=...)` returns only that identity's newest checkpoint; the one-argument form stays backward compatible.
- `load_auth_checkpoints(engagement_id)` returns the newest checkpoint per identity for hydration.

## Checks run

- `python -m ruff check` on all modified Python files → all checks passed.
- `python3 scripts/test_inventory.py --check` → inventory up to date (document regenerated for the new tests).
- Plan verification command: `python -m pytest tests/test_login.py tests/test_register.py tests/test_login_tool.py tests/test_register_tool.py tests/test_auth_sessions.py tests/test_auth_checkpoint.py -q` → **68 passed**.
- Broader auth/transport batch: `tests/test_mcp_server.py tests/test_mcp_server_integration.py tests/test_run_agent_tool.py tests/test_run_engagement.py tests/test_auth_boundaries.py tests/test_react_agent.py` → **250 passed**.
- Redaction suite: `tests/test_phase11_redaction_boundaries.py tests/test_phase11_cross_redactor_guard.py tests/test_secret_redaction.py tests/test_chain_exploit_redaction.py` → **94 passed**.
- Wrapper fixture execution: `tests/test_login_tool_verification.py -k level_execution` and `tests/test_register_tool_verification.py -k level_execution` → both passed.
- Observed unrelated failure while running `tests/test_aee_policy_recheck.py`: `TestRateWaitCannotOutliveThePolicy::test_window_closing_while_waiting_for_a_rate_slot_stops_the_backend` fails on the pre-policy window check (message `outside every permitted testing window`) in code untouched by W1.2.

## Open items

- Independent code review is required before merge.
- Live lab check was not run: no authorized target or operator identities were used, so the two-identity live acceptance item is unverified.
- Native TUI direct tool spawns outside the MCP server (for example a chat `llm_polyglot` call after a native `login`) do not hydrate checkpoints in the TypeScript parent yet. Login/register through the native runner persists the encrypted checkpoint and MCP pipeline calls hydrate it; the direct native-script path needs a TS runner follow-up.
- Checkpoint persistence requires Postgres (non-local mode) plus `AUTH_CHECKPOINT_KEY`; in local mode the in-process identity-scoped store and subprocess env still work, but a sibling process cannot restore the session.
- Committed on the branch; not pushed.
