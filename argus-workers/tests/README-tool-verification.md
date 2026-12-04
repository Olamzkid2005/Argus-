# Generated Tool Verification Suite

## Purpose

This test suite proves that every self-created (generated) tool in Argus can actually perform its intended security operation, not merely that Argus successfully generates, registers, or exposes the tool.

## The Problem

Without verification testing, Argus might:
1. Generate a login-testing tool ✓
2. Register it successfully ✓
3. Provide the correct input schema ✓
4. Successfully invoke it (no crash) ✓

...while the tool still fails to log into the target application.

## Test Levels

From the mission specification:

| Test Level | What It Proves |
|------------|----------------|
| **Generation** | Argus creates the tool correctly (definition YAML exists, has required metadata) |
| **Registration** | The tool is discoverable and callable (in the registry, can be invoked) |
| **Schema** | Inputs and outputs follow the expected format (parameters declared, output parseable) |
| **Execution** | The tool actually runs (starts, completes, returns structured result) |
| **Integration** | It interacts correctly with a real application (discovers forms, handles CSRF, etc.) |
| **End-to-End** | It completes the intended operation and verifies the result (authenticates AND accesses protected resource) |

The last two levels are the most critical. A login tool should not pass simply because it receives HTTP 200 — it must establish that authentication actually succeeded.

## Layout

| File | Responsibility |
|------|----------------|
| `test_generated_tool_verification.py` | Framework: levels, results, contracts, definition loading, generic steps, suite runner |
| `tool_verification_support.py` | Shared HTTP/CSRF probe, fixture launcher, parser integration |
| `tool_verification_specs.py` | One capability spec per tool + family verifiers (`ToolRunVerifier`, `AgentToolVerifier`) |
| `test_all_tool_verification.py` | Per-level tests for **every** tool definition |
| `test_login_tool_verification.py` | Login scenarios (form discovery, CSRF, redirect, protected resource, session expiry) |
| `test_register_tool_verification.py` | Registration scenarios (create, login, duplicate email, password mismatch) |
| `test_tool_verification_generic.py` | Rules of the framework itself and inventory checks |

## How to Run

### Full Suite

```bash
cd argus-workers
source venv/bin/activate
pytest tests/test_generated_tool_verification.py \
       tests/test_login_tool_verification.py \
       tests/test_register_tool_verification.py \
       tests/test_tool_verification_generic.py \
       tests/test_all_tool_verification.py \
       -v --timeout=180
```

### Via Makefile

```bash
make test-tool-verification
```

### Login Tool Only

```bash
pytest tests/test_login_tool_verification.py -v --timeout=120
```

## Fixture Apps

The verification tests use controlled fixture applications with known credentials:

### html-forms fixture (`test_fixtures/html-forms/`)

A simple Flask app with HTML login and registration forms.

| Credential | Value |
|------------|-------|
| Valid email | `admin@test.com` |
| Valid password | `password123` |
| Invalid email | `nonexistent@test.com` |
| Invalid password | `wrongpassword` |

**Endpoints:**
- `GET /health` — Health check
- `GET /login` — Login page (HTML form with CSRF)
- `POST /login` — Login handler
- `GET /register` — Registration page (HTML form with CSRF)
- `POST /register` — Registration handler
- `GET /admin` — Protected admin page (requires session)

**CSRF:** The fixture implements CSRF protection with tokens that verify but don't consume (so retry logic works).

### Other fixtures

- `auth-bypass/` — Lab fixture with IDOR, debug header bypass, exposed credentials
- `xss-playground/` — Reflected, DOM, and stored XSS endpoints
- `simple-web-app/` — Basic SQL injection demonstration

## Verification Framework

### Core Classes

**`VerificationContract`** — Complete verification result for one tool:
```python
contract = VerificationContract(
    tool_name="login",
    generation_passed=True,
    registration_passed=True,
    schema_passed=True,
    execution_passed=True,
    integration_passed=True,
    end_to_end_passed=True,
)
assert contract.all_passed  # True only when ALL levels pass
```

**`VerificationSuite`** — Runs verification for tools:
```python
suite = VerificationSuite()
contract = suite.verify_tool(
    "login",
    capability_verifier=LoginCapabilityVerifier("http://127.0.0.1:5000"),
)
```

The generic levels are introspected from the repository, not injected:
the definition YAML is loaded, registry membership is checked, the parameter
schema is validated, and the tool's own entrypoint is started. A level that
cannot run (an engine that is not installed, a name collision with a Python
console script) is recorded as **skipped with its reason** and never counts
as a pass: `contract.verified` means every level is accounted for,
`contract.all_passed` means every level actually ran and passed.

## Capability coverage

Every tool proves its **output-to-finding path** (end-to-end), so that level
never skips:

| Path | How it is proven |
|------|------------------|
| Live fixture run | The tool's entrypoint runs against a local fixture (`html-forms`, `simple-web-app`), a repository file (SAST/SCA shims), or a plain hostname (`dnsx`), and its output is parsed by the product parser |
| Documented output | Engines that cannot be installed print their documented output (nmap XML, nuclei JSONL, trivy JSON, …), which must parse into the expected finding type |
| Normalized record | Tools without a parser emit the pipeline's finding-record JSON, which must carry `type`, `severity` and `endpoint` |
| Agent wiring | In-process tools resolve to a concrete `AbstractTool` subclass that declares the same `tool_name` and overrides `execute()` |

Integration runs live for 44 of the 73 tools. The remaining 29 skip with an
explicit reason because their engine cannot be installed in this environment
(Go scanners such as `nuclei`, `nmap`, `ffuf`; `semgrep`/`trivy`; Playwright
browsers) — their end-to-end proof still passes. Add a `target_literal` entry
for a tool as soon as it can run offline.

### Why four tools are in both lists

`sqlmap`, `wpscan`, `bandit` and `pip-audit` have *both* a live target and a
documented sample — 25 live specs + 33 sample specs overlap on these 4, which
is how "44 live / 29 skip" reconciles to 73 (44 = 25 live + 17 agent +
`login` and `register`, whose bespoke verifiers also run live).

The two halves prove opposite directions, and that is the point. The live run
proves the real binary executes against a controlled target: `sqlmap` against
the non-DB-backed fixture must emit its explicit clean negative (never a
fabricated hit), `wpscan` must return `WPSCAN_NEGATIVE`, and `bandit` /
`pip-audit` must run their detection path over a real repository file. The
sample then proves the positive direction the fixture cannot produce:
documented output for a real hit (`SQL_INJECTION`, `WP_DB_BACKUP`,
`BANDIT_B608`, `DEPENDENCY_VULNERABILITY`) must parse into exactly that
finding type. A tool with only the live half could never prove its hits
parse; a tool with only the sample half could never prove it runs.

**`CapabilityVerifier`** (Protocol) — Tool-specific verification logic:
```python
class LoginCapabilityVerifier(CapabilityVerifier):
    def verify_integration(self, fixture_url: str) -> VerificationResult: ...
    def verify_end_to_end(self, fixture_url: str) -> VerificationResult: ...
```

### Generic Verification Steps

Every tool must pass these generic tests:

```python
steps = GenericVerificationSteps("login")

# Generation: tool definition exists
steps.generation_test(tool_definition_exists=True)

# Registration: tool is discoverable and callable
steps.registration_test(tool_is_discoverable=True, tool_is_callable=True)

# Schema: input/output formats correct
steps.schema_test(input_schema_valid=True, output_schema_valid=True)

# Execution: tool runs
steps.execution_test(tool_ran_successfully=True)

# Dependencies: required tools are available
steps.dependency_availability_test(dependencies_available=True)
```

## Login Tool Verification

### Test Scenarios

| Scenario | Expected Result |
|----------|-----------------|
| Valid username/password | Login succeeds, redirected to /admin |
| Invalid password | Login rejected with "Invalid credentials" |
| Invalid username | Login rejected with "Invalid credentials" |
| Missing credentials | Proper error returned (NO_CREDENTIALS) |
| CSRF protection | Token required, valid token allows login |
| Redirect handling | Redirect to /admin handled correctly |
| Session cookie issued | Cookie captured in auth context |
| Authenticated dashboard | /admin accessible with session |
| Session expires | After logout, /admin returns to /login |
| MFA required | Tool detects and reports 2FA requirement |

### Critical: Evidence Verification

The login tool must verify authenticated state using a **protected resource**, not just a successful login response:

```python
# CORRECT: Verify by accessing protected endpoint
auth_session.get("/admin", allow_redirects=False)
assert response.status_code == 200  # Not 302 to /login

# WRONG: Only checking login response
login_response = session.post("/login", data=credentials)
assert login_response.status_code == 200  # Could be a redirect page
```

This follows OWASP Web Security Testing Guide recommendations for authentication testing.

## Register Tool Verification

### Test Scenarios

| Scenario | Expected Result |
|----------|-----------------|
| Registration succeeds | New account created, redirected to /admin |
| Login after registration | Can authenticate with new credentials |
| Session after registration | Session cookie captured |
| Duplicate email | Registration rejected with "already registered" |
| Password mismatch | Registration rejected with mismatch error |
| CSRF protection | Token required for registration |

## Adding Verification for New Tools

Every definition must have a spec, enforced by
`test_every_definition_has_a_verifier_spec`. For a new tool:

1. Add its entry to `_LIVE` in `tool_verification_specs.py` when it can run
   against a controlled target, naming:
   - `fixture` (`html-forms`, `simple-web-app`, `xss-playground`, `auth-bypass`)
     plus `target_path` (for example `/user?id=1`), or `target_literal` for a
     repository file or hostname,
   - `extra_args` the entrypoint requires,
   - the `expected_finding_type` its output must produce,
     `expect_json_keys` for a structured result, or `accept_returncodes` when
     a non-zero exit is part of the tool's contract,
   - `expect_stdout` for an enumeration tool that emits entries rather than
     findings (`list`): its live stdout must equal the documented listing.
     This is only for tools with no finding contract; a scanner must be
     verified through a parser, never through a golden string.
2. If the engine is not installable here, add it to `_SAMPLES` with its
   documented output and the expected finding type: the test then proves the
   output → parser → finding path instead of skipping. Tools without a parser
   use the normalized finding-record JSON (validated for `type`, `severity`,
   `endpoint`).
3. If the tool is launched via `tools/run_agent_tool.py`, add its name to
   `_AGENT`: the verifier resolves it to a concrete `AbstractTool` subclass.
4. Tools needing richer scenario coverage (like login/register) keep a
   bespoke `CapabilityVerifier` next to their tests and are wired through
   `build_verifier`.

## Keeping this suite honest

This suite's value is directional: **a red run must mean a tool is broken,
never that the suite is strict.** The precedent is already in the git history
— making the suite green once meant fixing a dnsx false positive, arjun
reporting its own JSON keys as discovered parameters, polyglot shims printing
unproven "injection point" blocks, and unbounded local-model waits. In every
case the tool changed and the assertion did not.

Rules for keeping it that way:

1. **Fix the tool, never the probe.** A red level means the shim, parser,
   fixture or spec is wrong until proven otherwise. Editing framework
   pass/fail logic (or an `expected_finding_type`) to accept whatever the
   tool happens to emit converts this suite from verification into
   decoration: green output that proves nothing.
2. **Skips stay environmental.** A skip means "could not run here" (engine
   not installed, binary name collision, documented non-zero `--help`) with
   the reason recorded — never "does not work". A tool that is broken on
   this machine is a fail, not a skip. A shim whose engine is absent exits
   `127` and names the engine on stderr; the execution probe records that as
   an environmental skip, never as a pass. A shim that raises a traceback
   instead is a tool defect.
3. **Allowlists need citations.** Entries in `_HELP_EXITS_NON_ZERO` (and any
   future equivalent) must cite the upstream behavior they encode. A listing
   without a citation is a guess and should be rejected in review.
4. **Parsers drop the unproven.** New parsers follow the `llm_polyglot`
   precedent: a reflection without executable context is an observation, not a
   finding. When in doubt, the narrower attribution wins.

For reviewers: any diff that touches pass/fail logic in
`test_generated_tool_verification.py`, weakens an `expected_finding_type`, or
moves a tool from `_LIVE` to `_SAMPLES` must answer one question — *did the
tool get better, or did the test get easier?* If the answer is the test, the
run may be green but the suite is worth less than before.

## CI Integration

The verification suite (~7 min, spawns local fixture apps) is intentionally
*not* part of the fast inner loop:

```bash
make test                    # Fast: V5 TUI tests + backend unit tests
make test-tool-verification  # Full suite: run after touching tools, shims, parsers or specs
```

CI still gates on everything: `make ci-backend` runs the whole tree, and the
weekly `python-full-suite` workflow (`pytest tests/`) includes all five
verification files.

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) — Authentication testing methodology
- [Argus README](../README.md) — Project overview
- [test_fixtures/README.md](../test_fixtures/README.md) — Fixture documentation
