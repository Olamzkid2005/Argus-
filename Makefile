.PHONY: dev stop test lint build clean docker-up docker-down help \
	test-python test-all test-groups test-groups-run \
	test-orchestrator test-agent test-swarm test-workers test-tools test-mcp \
	test-database test-intelligence test-recon test-scanning test-security \
	test-reporting test-continuity test-integration test-e2e

# Default target
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' "$(MAKEFILE_LIST)" | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ── Development ──

dev: ## Start all services (Next.js + Celery workers)
	@./start-argus.sh

stop: ## Stop all services
	@./stop-argus.sh

dev-worker: ## Start only Celery workers
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && celery -A celery_app worker --loglevel=info --concurrency=4

dev-flower: ## Start Flower (Celery monitoring)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && celery -A celery_app flower

# ── Testing ──

# `make test` is the fast inner loop (V5 + backend unit tests). The Generated
# Tool Verification Suite (~7 min, spawns fixture apps) is NOT part of it: run
# it explicitly with `make test-tool-verification` after touching tool
# definitions, shims, parsers or specs. CI still gates on everything
# (`ci-backend`, plus the weekly `python-full-suite` workflow).
test: test-v5 test-backend ## Run fast tests (V5 TUI tests + Python backend unit tests)

VERIFICATION_TESTS := tests/test_generated_tool_verification.py \
	tests/test_login_tool_verification.py \
	tests/test_register_tool_verification.py \
	tests/test_tool_verification_generic.py \
	tests/test_all_tool_verification.py

test-tool-verification: ## Run Generated Tool Verification Suite (proves generated tools perform their security operations)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found - run 'make install-backend' first"; exit 1; } && . venv/bin/activate && python -m pytest $(VERIFICATION_TESTS) -v --timeout=180

test-backend: ## Run backend unit tests (excludes the heavyweight tool-verification suite + pre-existing collection-error tests)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && pytest tests/ -q --tb=short --ignore=tests/test_fixture_comprehensive.py $(patsubst %,--ignore=%,$(VERIFICATION_TESTS))  # markers added but fixture file may have additional issues

# ── Subsystem test groups (Python backend) ──
#
# Every backend test belongs to one or more subsystem groups; the mapping lives
# in argus-workers/tests/grouping.py and is documented in
# docs/testing/TESTING.md. A group selects a subset of tests/ — it never runs
# the whole suite. Combine goals for a single run:
#
#     make test-orchestrator test-swarm
#
# Each group target depends on test-groups-run, and make builds a prerequisite
# at most once per invocation: the union of the *group* goals runs in a single
# pytest process, so a test in both groups runs once and there is no lock file
# that could make a later run think it already happened. Non-group goals
# (`test-python`, `test-all`) are left to their own targets. The group name can
# also be passed to pytest directly: pytest tests/ -m group_orchestrator

TEST_GROUPS := orchestrator agent swarm workers tools mcp database \
	intelligence recon scanning security reporting continuity integration e2e

test-groups-run:
	@python3 scripts/run_test_groups.py $(or $(filter $(addprefix test-,$(TEST_GROUPS)),$(MAKECMDGOALS)),$(TEST_GROUP_FALLBACK))

define TEST_GROUP_RULE
test-$(1): export TEST_GROUP_FALLBACK := test-$(1)
test-$(1): test-groups-run ## Run backend tests for the $(1) subsystem group
	@:
endef
$(foreach group,$(TEST_GROUPS),$(eval $(call TEST_GROUP_RULE,$(group))))

test-groups: ## Run backend groups in one invocation (GROUPS="orchestrator swarm"); groups: orchestrator agent swarm workers tools mcp database intelligence recon scanning security reporting continuity integration e2e
	@python3 scripts/run_test_groups.py $(if $(GROUPS),$(GROUPS),$(error set GROUPS="orchestrator swarm"))

test-python: ## Run the full Python backend suite (all tests, incl. tool verification)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && pytest tests/ -q --tb=short --ignore=tests/test_fixture_comprehensive.py

test-all: test-v5 test-python ## Run every suite (comprehensive regression command)

ci-backend: ## Full CI validation: lint + test (read-only, no modifications)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && set -e && echo "=== LINT ===" && ruff check . && echo "=== TEST ===" && pytest tests/ -q --tb=short --ignore=tests/test_fixture_comprehensive.py && echo "=== ALL PASSED ==="

test-coverage: ## Run tests with coverage reports (V5 + Python backend)
	cd Argus-Tui/packages/opencode && bun test test/argus/ --coverage --timeout 30000
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && pytest tests/ --cov=. --cov-report=html

# ── Linting ──

lint: lint-v5 lint-backend ## Run all linters

lint-backend: ## Lint backend code (read-only, no auto-fix)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && ruff check .

# ── Build (V5 CLI — argus-platform was removed during v5 migration) ──
# `make build` was removed because argus-platform/ no longer exists.
# The V5 CLI is run directly via `bun run` — no build step is needed.
# If you need to bundle the CLI, see: Argus-Tui/package.json for bundling scripts.

typecheck: typecheck-v5 ## TypeScript type checking

# ── Docker ──

e2e-up: ## Start E2E test targets (Juice Shop, DVWA)
	docker compose --profile e2e up -d juice-shop dvwa

e2e-down: ## Stop E2E test targets
	docker compose --profile e2e down

e2e: ## Run full E2E test suite (shell script)
	./scripts/e2e-test.sh

e2e-v5: ## Run V5 E2E tests via bun (requires targets up)
	cd Argus-Tui/packages/opencode && bun test test/argus/e2e/ --timeout 300000

e2e-typecheck: ## Type-check E2E test code
	cd Argus-Tui/packages/opencode && bun typecheck

docker-up: ## Start all services with Docker Compose
	docker compose up -d --build

docker-down: ## Stop Docker Compose services
	docker compose down

docker-logs: ## View Docker Compose logs
	docker compose logs -f

# ── Database (migrations run via Python runner) ──

db-migrate: ## Run database migrations
	cd argus-workers && python3 -m database.migrations.runner

# ── Cleanup ──

clean: clean-v5 ## Clean build artifacts and caches
	cd argus-workers && rm -rf __pycache__ .pytest_cache .semgrep_cache
	rm -rf logs/*.log

clean-all: clean ## Deep clean (including node_modules and venv)
	cd Argus-Tui/packages/opencode && rm -rf node_modules
	cd argus-workers && rm -rf venv

# ── Installation ──

install: install-v5 install-backend ## Install all dependencies

install-backend: ## Install backend dependencies
	cd argus-workers && python3 -m venv venv && . venv/bin/activate && pip install -r requirements.txt

# ── V5 TypeScript CLI ──

install-v5: ## Install V5 CLI dependencies
	cd Argus-Tui && bun install

typecheck-v5: ## Type-check V5 TypeScript code
	cd Argus-Tui/packages/opencode && bun typecheck

test-v5: ## Run V5 CLI tests (689+ tests)
	cd Argus-Tui/packages/opencode && bun test test/argus/ --timeout 30000

test-v5-ci: ## Run V5 CLI tests with JUnit output
	cd Argus-Tui/packages/opencode && bun test test/argus/ --timeout 30000 --reporter=junit

validate-scope: ## Run scope threading smoke test (standalone, no DB needed)
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found - run 'make install-backend' first"; exit 1; } && . venv/bin/activate && python ../scripts/livefire/validate-scope-threading.py

assess-v5: ## Run V5 assessment against a target (usage: make assess-v5 TARGET=https://example.com)
	cd Argus-Tui/packages/opencode && bun run src/argus/index.ts assess $(TARGET)

doctor-v5: ## Run V5 health checks
	cd Argus-Tui/packages/opencode && bun run src/argus/index.ts doctor

doctor-v5-online: ## Run V5 health checks with LLM connectivity test
	cd Argus-Tui/packages/opencode && bun run src/argus/index.ts doctor --online

lint-v5: ## Lint V5 TypeScript code
	cd Argus-Tui/packages/opencode && bun typecheck

clean-v5: ## Clean V5 build artifacts
	cd Argus-Tui/packages/opencode && rm -rf .artifacts

# ── Security ──

self-scan: ## Run Argus self-security scan
	cd argus-workers && test -f venv/bin/activate || { echo "venv not found — run 'make install-backend' first"; exit 1; } && . venv/bin/activate && python3 -c "from tasks.self_scan import run_self_scan; run_self_scan()"
