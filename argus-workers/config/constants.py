"""Named constants for the Argus worker system — organized into dataclass groups.

B.12: Refactored from flat module-level constants into grouped dataclasses
for discoverability, type safety, and IDE autocompletion.
"""

import logging
import os
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Timeouts
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class TimeoutConfig:
    hard_timeout_seconds: int = (
        7200  # 2 hours — recon + scan + analyze can exceed 1 hour
    )
    tool_timeout_default: int = 180  # 3 minutes default tool timeout
    tool_timeout_short: int = 60  # 1 minute for quick tools
    tool_timeout_long: int = 300  # 5 minutes for heavy tools
    web_scanner_check_timeout: int = 600  # 10 min for all checks batch
    scope_validation_timeout: int = 5  # 5s for scope DB lookup
    ssl_timeout: int = 10  # SSL verification timeout
    llm_review_timeout: int = 60  # per-finding LLM analysis timeout in seconds
    llm_agent_timeout_seconds: int = 30  # LLM agent timeout

    @classmethod
    def from_env(cls) -> "TimeoutConfig":
        return cls(
            web_scanner_check_timeout=int(
                os.getenv("ARGUS_WEB_SCANNER_CHECK_TIMEOUT", "600")
            ),
            scope_validation_timeout=int(
                os.getenv("ARGUS_SCOPE_VALIDATION_TIMEOUT", "5")
            ),
            llm_agent_timeout_seconds=int(os.getenv("LLM_AGENT_TIMEOUT_SECONDS", "30")),
        )


# ──────────────────────────────────────────────
# Rate limiting
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class RateLimitConfig:
    delay_ms: int = 200
    max_concurrent_requests: int = 20

    @classmethod
    def from_env(cls) -> "RateLimitConfig":
        return cls(
            delay_ms=int(os.getenv("ARGUS_RATE_LIMIT_DELAY_MS", "200")),
            max_concurrent_requests=int(os.getenv("ARGUS_MAX_CONCURRENT", "20")),
        )


# ──────────────────────────────────────────────
# Content & batch limits
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class ContentLimits:
    max_content_length: int = 1000  # Max chars to store in evidence
    max_findings_per_batch: int = 50  # Batch insert size
    max_endpoints_per_scan: int = 1000  # Max endpoints to process
    max_tool_output_bytes: int = 100 * 1024 * 1024  # 100MB max tool output


# ──────────────────────────────────────────────
# Retries
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class RetryConfig:
    max_tool_retries: int = 2  # Number of retry attempts
    retry_backoff_base: int = 2  # Exponential backoff base
    llm_max_retries: int = 2
    llm_agent_max_retries: int = 2


# ──────────────────────────────────────────────
# Scanning
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class ScanConfig:
    default_aggressiveness: str = "default"
    max_pages_to_crawl: int = 10
    max_parameters_to_fuzz: int = 20


# ──────────────────────────────────────────────
# SSRF prevention (Git clone)
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class GitSSRFConfig:
    allowed_git_schemes: tuple[str, ...] = ("https", "http", "ssh")
    host_allowlist: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            sorted(
                {
                    "github.com",
                    "gitlab.com",
                    "gitlab.freedesktop.org",
                    "bitbucket.org",
                    "gist.github.com",
                    "git.sr.ht",
                    "git.kernel.org",
                    "git.savannah.gnu.org",
                    "git.savannah.nongnu.org",
                    "gitlab.gnome.org",
                    "gitlab.kitware.com",
                    "gitlab.xfce.org",
                    "gitlab.archlinux.org",
                }
            )
        )
    )

    @classmethod
    def from_env(cls) -> "GitSSRFConfig":
        """Legacy direct-env construction.

        Presence of ``ARGUS_GIT_HOST_POLICY`` is the explicit-policy marker.
        When it is absent this remains the old defaults-plus-hosts behavior;
        when present, an empty ``ARGUS_ALLOWED_GIT_HOSTS`` means no custom
        hosts at all and must not imply an absent override.
        """
        if "ARGUS_GIT_HOST_POLICY" not in os.environ:
            base = cls()
            extra = os.getenv("ARGUS_ALLOWED_GIT_HOSTS", "")
            if extra.strip():
                extra_hosts = tuple(
                    sorted(h.strip() for h in extra.split(",") if h.strip())
                )
                return cls(
                    host_allowlist=tuple(
                        sorted(set(base.host_allowlist) | set(extra_hosts))
                    )
                )
            return base

        if os.getenv("ARGUS_GIT_HOST_POLICY", "").strip() == "allow_all":
            return cls(host_allowlist=())
        extra = os.getenv("ARGUS_ALLOWED_GIT_HOSTS", "")
        extra_hosts = tuple(sorted(h.strip() for h in extra.split(",") if h.strip()))
        base = cls()
        return cls(
            host_allowlist=tuple(sorted(set(base.host_allowlist) | set(extra_hosts)))
        )

    @classmethod
    def from_config(cls, config_manager: object | None = None) -> "GitSSRFConfig":
        """
        Create config from the YAML-backed ConfigManager singleton.

        Reads ``security.git_host_policy`` and ``security.allowed_git_hosts``
        from argus.config.yaml.

        Propagates ``ImportError`` (config module unavailable) and
        ``RuntimeError`` (singleton not initialized) so callers know the
        YAML config was not loaded. The module-level ``CONFIG`` singleton
        uses ``_git_ssrf_factory()`` which logs at ``ERROR`` level and
        falls back to defaults.

        Blocker 65: previously caught these exceptions silently and fell
        back to the default allowlist, which could allow SSRF against
        unlisted git hosts when the ConfigManager was misconfigured.
        """
        if config_manager is None:
            from config.config_manager import get_config

            cm: Any = get_config()
        else:
            cm = config_manager

        # The TS runtime forwards its resolved policy in the worker environment
        # (ARGUS_GIT_HOST_POLICY / ARGUS_ALLOWED_GIT_HOSTS). This worker reads a
        # different YAML file, so presence—not non-emptiness—must select env:
        # an explicitly forwarded empty host list means curated defaults only
        # and must not fall back to this worker YAML's extra hosts.
        forwarded = "ARGUS_GIT_HOST_POLICY" in os.environ
        env_policy = os.getenv("ARGUS_GIT_HOST_POLICY", "").strip()
        policy = env_policy if forwarded else cm.get("security.git_host_policy", "allowlist")
        if policy == "allow_all":
            return cls(host_allowlist=())  # Empty tuple = allow all

        if forwarded:
            env_hosts = os.getenv("ARGUS_ALLOWED_GIT_HOSTS", "")
            extra_hosts = [h.strip() for h in env_hosts.split(",") if h.strip()]
        else:
            extra_hosts = cm.get("security.allowed_git_hosts", [])
        base = cls()  # Get defaults
        merged = tuple(sorted(set(base.host_allowlist) | set(extra_hosts)))
        return cls(host_allowlist=merged)


# ──────────────────────────────────────────────
# Hypothesis Engine
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class HypothesisConfig:
    max_input_findings: int = 5000  # Cap findings fed to generate()
    max_output: int = 20  # Max hypotheses per engagement


# ──────────────────────────────────────────────
# Circuit breaker
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class CircuitBreakerConfig:
    failure_threshold: int = 3
    cooldown_seconds: int = 300

    @classmethod
    def from_config(cls, config_manager: object | None = None) -> "CircuitBreakerConfig":
        """
        Create config from the YAML-backed ConfigManager singleton.

        Accepts an optional ``config_manager`` parameter for testability
        (dependency injection). When omitted, uses the module-level singleton.
        Falls back to the dataclass defaults if the ConfigManager is
        not available or the keys are not set.

        The YAML uses ``max_failures`` / ``cooldown_ms`` keys::

            tools:
              circuit_breaker:
                max_failures: 5
                cooldown_ms: 300000

        The ``from_config`` method maps these to the dataclass field names
        ``failure_threshold`` / ``cooldown_seconds``.

        Args:
            config_manager: Optional ConfigManager instance. If provided,
                            it is used directly instead of the singleton.
        """
        try:
            if config_manager is None:
                from config.config_manager import get_config

                cm: Any = get_config()
            else:
                cm = config_manager

            # Support both naming conventions:
            #   YAML: max_failures / cooldown_ms  (legacy)
            #   YAML: failure_threshold / cooldown_seconds  (direct)
            threshold = cm.get("tools.circuit_breaker.failure_threshold", None)
            if threshold is None:
                threshold = cm.get(
                    "tools.circuit_breaker.max_failures", cls.failure_threshold
                )

            # cooldown_ms is milliseconds (argus.config.yaml); cooldown_seconds
            # is seconds (argus-workers/config/argus_config.yaml). Never treat
            # a millisecond value as seconds.
            cooldown_seconds = cm.get(
                "tools.circuit_breaker.cooldown_seconds", None
            )
            if cooldown_seconds is not None:
                cooldown = int(cooldown_seconds)
            else:
                cooldown_ms = cm.get("tools.circuit_breaker.cooldown_ms", None)
                cooldown = (
                    int(cooldown_ms) // 1000
                    if cooldown_ms is not None
                    else cls.cooldown_seconds
                )

            return cls(
                failure_threshold=int(threshold),
                cooldown_seconds=cooldown,
            )
        except (ImportError, RuntimeError, ValueError):
            logger.warning(
                "CircuitBreakerConfig.from_config(): ConfigManager unavailable — "
                "using default circuit breaker settings (threshold=%d, cooldown=%ds). "
                "Configure tools.circuit_breaker in argus-workers/config/argus_config.yaml "
                "or argus.config.yaml to customize.",
                cls.failure_threshold,
                cls.cooldown_seconds,
            )
            return cls()


# ──────────────────────────────────────────────
# SSL/TLS
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class TLSConfig:
    minimum_version: str = "TLSv1.2"


# ──────────────────────────────────────────────
# LLM — General
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class LLMGeneralConfig:
    max_retries: int = 2
    max_cost_per_engagement: float = 10.00  # $10.00 max LLM spend per engagement (raised from $0.50)
    # Blocker 4 fix: The original $0.50 cap caused the agent to silently switch to
    # deterministic mode mid-engagement. A nuclei scan with 100 templates alone can
    # cost $0.05-$0.15. With tool selection + analysis, a real engagement needs $5-10.


# ──────────────────────────────────────────────
# LLM — Response Analysis
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class LLMReviewConfig:
    enabled: bool = True
    confidence_threshold: float = 0.7  # only review findings below this
    min_confidence: float = 0.3  # skip findings below this (too noisy)
    max_response_chars: int = 3000  # truncate response body
    max_per_engagement: int = 20  # cap total analyses per engagement
    timeout: int = 60  # per-finding LLM analysis timeout in seconds
    model: str = "gpt-4o-mini"


# ──────────────────────────────────────────────
# LLM — Payload Generation
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class LLMPayloadConfig:
    enabled: bool = True
    cache_ttl: int = 3600  # 1 hour cache TTL
    max_generated_payloads: int = 2  # max LLM payloads per probe context
    model: str = "gpt-4o-mini"


# ──────────────────────────────────────────────
# LLM — Agent (ReAct Loop)
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class LLMAgentConfig:
    enabled: bool = True
    model: str = "gpt-4o-mini"
    max_iterations: int = 10
    temperature: float = 0.1
    max_tokens_plan: int = 1000  # tokens per tool selection / review call
    max_tokens_synth: int = 2000  # tokens for findings synthesis
    max_tokens_report: int = 3000  # tokens for final report
    context_max_tokens: int = 6000  # max context passed to LLM (raised from 3500)
    # Blocker 11 fix: The original 3500 token limit caused get_context() to
    # drop from 6 observations to just 3 when tool outputs were verbose.
    # Combined with the new cumulative findings summary, 6000 tokens gives
    # the LLM both the big-picture view AND detailed recent observations.
    # Modern LLM context windows (128K+) handle this easily.
    # Blocker 64: zero_finding_stop (4) must be > Governance low_signal_threshold (3).
    # This ensures Governance's low-signal detection fires FIRST, providing an
    # informative stop reason instead of a generic "empty output" stop.
    # Must stay > governance.py:_DEFAULT_LOW_SIGNAL_THRESHOLD.
    zero_finding_stop: int = 4

    @classmethod
    def from_env(cls) -> "LLMAgentConfig":
        return cls(
            model=os.getenv("LLM_AGENT_MODEL", "gpt-4o-mini"),
            max_iterations=int(os.getenv("LLM_AGENT_MAX_ITERATIONS", "10")),
            temperature=float(os.getenv("LLM_AGENT_TEMPERATURE", "0.1")),
            max_tokens_plan=int(os.getenv("LLM_AGENT_MAX_TOKENS_PLAN", "1000")),
            zero_finding_stop=int(os.getenv("LLM_AGENT_ZERO_FINDING_STOP", "4")),
        )


# ──────────────────────────────────────────────
# LLM — Cost Guard
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class LLMCostConfig:
    max_cost_usd: float = 5.00  # $5.00 max agent LLM spend (raised from $0.25)
    # Blocker 4 fix: The original $0.25 cap was designed for gpt-4o-mini at ~$0.0002/call.
    # At 1250 calls, this gives 125 tool selections — enough for most engagements.
    # But the cap didn't account for multi-token responses (analysis, report) or
    # retries. $5.00 provides headroom for real-world engagements with 10-50 tools.
    cost_per_1k_input: float = 0.000150  # gpt-4o-mini input cost
    cost_per_1k_output: float = 0.000600  # gpt-4o-mini output cost

    @classmethod
    def from_env(cls) -> "LLMCostConfig":
        return cls(
            max_cost_usd=float(os.getenv("LLM_AGENT_MAX_COST_USD", "5.00")),
            cost_per_1k_input=float(
                os.getenv("LLM_AGENT_COST_PER_1K_INPUT", "0.000150")
            ),
            cost_per_1k_output=float(
                os.getenv("LLM_AGENT_COST_PER_1K_OUTPUT", "0.000600")
            ),
        )


# ──────────────────────────────────────────────
# Factory wrappers that surface config failures at ERROR level
# rather than silently catching (blocker 65 fix).
# ──────────────────────────────────────────────


def _git_ssrf_factory() -> GitSSRFConfig:
    """Factory for GitSSRFConfig that logs errors instead of crashing.

    ``GitSSRFConfig.from_config()`` now propagates ``ImportError`` and
    ``RuntimeError`` (blocker 65). This wrapper catches them at the
    module-init level so the ``CONFIG`` singleton can still be constructed,
    but logs at ERROR severity so operators know the YAML config failed.
    """
    try:
        return GitSSRFConfig.from_config()
    except (ImportError, RuntimeError) as e:
        logger.error(
            "GitSSRFConfig.from_config() failed: %s — "
            "using default host allowlist. The YAML config at "
            "argus-workers/config/argus_config.yaml and argus.config.yaml "
            "was NOT loaded; git SSRF protection may not reflect configured policies.",
            e,
        )
        return GitSSRFConfig()


# ──────────────────────────────────────────────
# Top-level config singleton — all groups merged
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class ArgusConfig:
    timeouts: TimeoutConfig = field(default_factory=TimeoutConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig.from_env)
    content: ContentLimits = field(default_factory=ContentLimits)
    retries: RetryConfig = field(default_factory=RetryConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    git_ssrf: GitSSRFConfig = field(default_factory=_git_ssrf_factory)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig.from_config)
    hypothesis: HypothesisConfig = field(default_factory=HypothesisConfig)
    tls: TLSConfig = field(default_factory=TLSConfig)
    llm: LLMGeneralConfig = field(default_factory=LLMGeneralConfig)
    llm_review: LLMReviewConfig = field(default_factory=LLMReviewConfig)
    llm_payload: LLMPayloadConfig = field(default_factory=LLMPayloadConfig)
    llm_agent: LLMAgentConfig = field(default_factory=LLMAgentConfig.from_env)
    llm_cost: LLMCostConfig = field(default_factory=LLMCostConfig.from_env)


# Instantiate the single source of truth
CONFIG = ArgusConfig()

# ── Legacy flat-constant aliases (for backward compat during migration) ──
HARD_TIMEOUT_SECONDS = CONFIG.timeouts.hard_timeout_seconds
TOOL_TIMEOUT_DEFAULT = CONFIG.timeouts.tool_timeout_default
TOOL_TIMEOUT_LONG = CONFIG.timeouts.tool_timeout_long
RATE_LIMIT_DELAY_MS = CONFIG.rate_limit.delay_ms
MAX_CONCURRENT_REQUESTS = CONFIG.rate_limit.max_concurrent_requests
MAX_TOOL_RETRIES = CONFIG.retries.max_tool_retries
DEFAULT_AGGRESSIVENESS = CONFIG.scan.default_aggressiveness
MAX_PAGES_TO_CRAWL = CONFIG.scan.max_pages_to_crawl
MAX_PARAMETERS_TO_FUZZ = CONFIG.scan.max_parameters_to_fuzz
WEB_SCANNER_CHECK_TIMEOUT = CONFIG.timeouts.web_scanner_check_timeout
ALLOWED_GIT_SCHEMES = CONFIG.git_ssrf.allowed_git_schemes
GIT_HOST_ALLOWLIST = CONFIG.git_ssrf.host_allowlist
CIRCUIT_BREAKER_THRESHOLD = CONFIG.circuit_breaker.failure_threshold
CIRCUIT_BREAKER_COOLDOWN = CONFIG.circuit_breaker.cooldown_seconds
HYPOTHESIS_MAX_INPUT_FINDINGS = CONFIG.hypothesis.max_input_findings
HYPOTHESIS_MAX_OUTPUT = CONFIG.hypothesis.max_output
SSL_TIMEOUT = CONFIG.timeouts.ssl_timeout
LLM_REVIEW_CONFIDENCE_THRESHOLD = CONFIG.llm_review.confidence_threshold
LLM_REVIEW_MIN_CONFIDENCE = CONFIG.llm_review.min_confidence
LLM_REVIEW_MAX_RESPONSE_CHARS = CONFIG.llm_review.max_response_chars
LLM_REVIEW_MAX_PER_ENGAGEMENT = CONFIG.llm_review.max_per_engagement
LLM_REVIEW_TIMEOUT = CONFIG.timeouts.llm_review_timeout
LLM_RESPONSE_ANALYSIS_MODEL = CONFIG.llm_review.model
LLM_PAYLOAD_GENERATION_ENABLED = CONFIG.llm_payload.enabled
LLM_PAYLOAD_CACHE_TTL = CONFIG.llm_payload.cache_ttl
LLM_MAX_GENERATED_PAYLOADS = CONFIG.llm_payload.max_generated_payloads
LLM_PAYLOAD_GENERATION_MODEL = CONFIG.llm_payload.model
LLM_MAX_COST_PER_ENGAGEMENT = CONFIG.llm.max_cost_per_engagement
LLM_AGENT_MODEL = CONFIG.llm_agent.model
LLM_AGENT_MAX_ITERATIONS = CONFIG.llm_agent.max_iterations
LLM_AGENT_TEMPERATURE = CONFIG.llm_agent.temperature
LLM_AGENT_MAX_TOKENS_PLAN = CONFIG.llm_agent.max_tokens_plan
LLM_AGENT_MAX_TOKENS_SYNTH = CONFIG.llm_agent.max_tokens_synth
LLM_AGENT_MAX_TOKENS_REPORT = CONFIG.llm_agent.max_tokens_report
LLM_AGENT_CONTEXT_MAX_TOKENS = CONFIG.llm_agent.context_max_tokens
LLM_AGENT_MAX_COST_USD = CONFIG.llm_cost.max_cost_usd
LLM_AGENT_COST_PER_1K_INPUT = CONFIG.llm_cost.cost_per_1k_input
LLM_AGENT_COST_PER_1K_OUTPUT = CONFIG.llm_cost.cost_per_1k_output
LLM_AGENT_TIMEOUT_SECONDS = CONFIG.timeouts.llm_agent_timeout_seconds
LLM_AGENT_ZERO_FINDING_STOP = CONFIG.llm_agent.zero_finding_stop
