"""
LLM Client - Unified wrapper for OpenAI SDK and generic HTTP API.
Supports both async and sync calls with retry logic.

API key resolution order (first found wins):
1. Explicit api_key parameter passed to constructor
2. Run-level config handed down by the driver in agent_init (the planner's
   provider credential — see config/llm_env.py::set_worker_llm_config)
3. LLM_API_KEY environment variable (Argus's own configuration)
4. Database user_settings (scoped to user_email)
5. Redis key settings:*:openrouter_api_key (configured via UI Settings page)

Ambient provider variables (OPENAI_API_KEY, ANTHROPIC_API_KEY, ...) belong to
whichever tool exported them and are NOT used unless
ARGUS_ALLOW_AMBIENT_LLM_ENV=1 is set — see config/llm_env.py.
"""

import asyncio
import json
import logging
import os
import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Any

from config.constants import LLM_AGENT_COST_PER_1K_INPUT, LLM_AGENT_COST_PER_1K_OUTPUT
from config.custom_models import (
    chat_completions_url,
    resolve_custom_model,
    resolve_custom_model_key,
)
from config.llm_env import resolve_llm_api_key, worker_llm_config
from exceptions import LLMProviderRefusal, LLMUnavailableError
from utils.logging_utils import ScanLogger

logger = logging.getLogger(__name__)


#: Refusal phrases at the start of an HTTP 200 completion. Deliberately
#: anchored: a technical answer that merely mentions the word "cannot" is not
#: a provider refusal.
_REFUSAL_PATTERN = re.compile(
    r"^\s*(?:i'?m sorry|i am sorry|i can(?:'|no)t|i cannot|i must decline|"
    r"i won'?t|i will not|as an ai|unfortunately,? i can(?:'|no)t|sorry,? (?:but )?i)",
    re.IGNORECASE,
)


def _looks_like_refusal(text: str) -> bool:
    snippet = (text or "").strip()[:400]
    return bool(snippet and _REFUSAL_PATTERN.match(snippet))


@dataclass
class LLMResponse:
    """Response from an LLM call with token and cost tracking."""

    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


class LLMClient:
    """
    Unified LLM client supporting OpenAI SDK and generic HTTP API.

    Automatically detects provider from environment. Provides both
    async and sync methods. Implements retry with exponential backoff.
    Graceful degradation: is_available() returns False if not configured.
    """

    def __init__(
        self,
        provider: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        api_url: str | None = None,
        max_retries: int = 2,
        redis_url: str | None = None,
        user_email: str | None = None,
        fallbacks: list[dict[str, Any]] | None = None,
    ):
        """
        Initialize LLM client.

        Provider/model/URL resolution order:
        1. Explicit arguments to this constructor
        2. Run-level config handed down by the driver in agent_init
           (config/llm_env.py::set_worker_llm_config) — the model the TypeScript
           planner resolved from OpenCode's provider registry, so both runtimes
           use the same model for a run
        3. The custom-model registry (config/custom_models.json) when the
           requested model name is registered there
        4. LLM_PROVIDER / LLM_MODEL / LLM_API_URL environment variables

        API key resolution order:
        1. Explicit api_key parameter
        2. The run-level config's key (the planner's provider credential)
        3. LLM_API_KEY environment variable (Argus's own configuration)
        4. Database user_settings (scoped to user_email if provided)
        5. Redis key settings:{user_email}:openrouter_api_key (from UI Settings page)

        Ambient provider variables are ignored unless ARGUS_ALLOW_AMBIENT_LLM_ENV=1
        (config/llm_env.py).

        Args:
            provider: "openai" or "generic". Auto-detects from env if None.
            model: Model name. Defaults to env LLM_MODEL or "gpt-4o-mini".
            api_key: API key. Pass explicitly to override env/Redis.
            api_url: Base URL for generic provider. Defaults to env LLM_API_URL.
            max_retries: Max retry attempts on failure (default 2).
            redis_url: Redis URL for loading key from UI Settings (defaults to REDIS_URL env).
            user_email: User email for tenant-scoped API key lookup (M-v5-01).
                        When set, keys are scoped to this user only, preventing
                        cross-tenant billing leakage.
        """
        # Run-level config (agent_init handoff) beats env defaults: it names the
        # exact model this run must use, and using a different one would make the
        # worker disagree with the planner that orchestrated it.
        run_config = worker_llm_config()
        run_api_url = run_config.api_url if run_config else None
        run_provider = run_config.provider if run_config else None
        run_model = run_config.model if run_config else None
        run_key = run_config.api_key if run_config else None

        self.provider = provider or run_provider or os.getenv("LLM_PROVIDER", "openai")
        # Declare typed fields before conditional assignment blocks
        self.api_url: str = api_url or run_api_url or ""
        self.model: str = (model or run_model or os.getenv("LLM_MODEL")) or "gpt-4o-mini"
        self.max_retries = max_retries
        self._user_email = user_email

        # True when the endpoint came from an explicit argument or the driver's
        # handoff rather than being inferred from the key's prefix. Needed below
        # so an sk-or- key cannot re-route the run away from the provider that the
        # planner selected. The local-server transport has no URL of its own but
        # is just as explicit: OpenCode makes the call, so prefix re-routing
        # must not apply there either.
        self._run_config = run_config
        self._uses_opencode_server = bool(
            run_config and run_config.uses_opencode_server
        )
        endpoint_from_config = bool(api_url or run_api_url or self._uses_opencode_server)

        # Custom cyber models (config/custom_models.json): when the requested
        # model name is registered and neither an explicit argument nor the
        # driver's handoff named an endpoint, fill endpoint + model id from
        # the registry. Explicit and handoff values always win; the registry
        # only supplies what they leave unset.
        self._custom_model = None
        if not endpoint_from_config:
            requested = (model or run_model or os.getenv("LLM_MODEL") or "").strip()
            entry = resolve_custom_model(requested) if requested else None
            if entry is not None:
                self._custom_model = entry
                self.api_url = chat_completions_url(entry.base_url)
                self.model = entry.model
                if provider is None and run_provider is None:
                    self.provider = "generic"
                endpoint_from_config = True

        # Resolve API key: explicit > driver handoff > custom-model entry >
        # Argus's own env vars > DB > Redis.
        # The handoff key sits ahead of LLM_API_KEY because the handoff model may
        # belong to a different provider than the one .env was written for.
        # Ambient provider vars are opt-in only (config/llm_env.py).
        # DB and Redis lookups are scoped to user_email when available (M-v5-01).
        registry_key: str | None = None
        if self._custom_model is not None and api_key is None and run_key is None:
            registry_key = resolve_custom_model_key(self._custom_model)
        resolved_key: str | None = (
            (api_key if api_key and api_key.strip() else None)
            or run_key
            or registry_key
            or resolve_llm_api_key()
        )
        if not resolved_key and not self._uses_opencode_server:
            # The DB and Redis keys exist to find a credential to call a
            # provider with. Through the local OpenCode server there is none to
            # find — OpenCode holds it — so do not reach outside this process
            # for one (and do not log a scary un-scoped lookup either).
            resolved_key = self._load_key_from_db() or self._load_key_from_redis(redis_url)
        self.api_key: str | None = resolved_key

        if run_config:
            logger.info(
                "Using run-level LLM config from driver: provider_id=%s model=%s url=%s",
                run_config.provider_id or run_config.source,
                self.model,
                self.api_url,
            )

        # Auto-detect provider from API key prefix
        # Blocker 55: Validate API key prefix against known providers.
        # When the prefix doesn't match any known pattern, log a warning so
        # the operator knows to set LLM_PROVIDER explicitly.
        if self.api_key and not endpoint_from_config:
            _known_prefix = True
            if self.api_key.startswith("sk-or-"):
                # OpenRouter
                self.provider = "generic"
                self.api_url = "https://openrouter.ai/api/v1/chat/completions"
            elif self.api_key.startswith("ul_"):
                # UncensoredLabs (OpenAI-compatible gateway)
                self.provider = "generic"
                self.api_url = (api_url or os.getenv(
                    "LLM_API_URL",
                    "https://uncensoredlabs.dev/v1/chat/completions",
                )) or ""
            elif self.api_key.startswith("sk-proj-"):
                # OpenAI project API key (new format)
                self.provider = "openai"
                self.api_url = (api_url or os.getenv(
                    "LLM_API_URL",
                    "https://api.openai.com/v1/chat/completions",
                )) or ""
            elif self.api_key.startswith("sk-"):
                # OpenAI legacy key (sk-...) or compatible
                self.provider = "openai"
                self.api_url = (api_url or os.getenv(
                    "LLM_API_URL",
                    "https://api.openai.com/v1/chat/completions",
                )) or ""
            elif self.api_key.startswith("AIzaSy") or self.api_key.startswith("AQ."):
                # Google Gemini / AI Studio (AIzaSy=old format, AQ.=new format)
                self.provider = "generic"
                self.api_url = (api_url or os.getenv(
                    "LLM_API_URL",
                    "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                )) or ""
                # Default model for Gemini if not explicitly set
                if not model and not os.getenv("LLM_MODEL"):
                    self.model = "gemini-2.0-flash"
            elif self.api_key.startswith("sk-ant-"):
                # Anthropic — NOT auto-configurable because Anthropic's API is not
                # OpenAI-compatible (different payload format).
                # Gap 9.5: Instead of silently falling through to OpenAI payload format
                # (which would fail with a confusing auth error), emit a loud warning
                # and mark the client as unavailable until properly configured.
                _known_prefix = True
                self._has_anthropic_key_without_config = (
                    self.provider == "openai"
                    and not os.getenv("LLM_PROVIDER")
                )
                if self._has_anthropic_key_without_config:
                    logger.error(
                        "ANTHROPIC API KEY DETECTED (sk-ant-...) but Anthropic's API is not "
                        "OpenAI-compatible and cannot be auto-configured.\n"
                        "To use Anthropic, set these environment variables:\n"
                        "  LLM_PROVIDER=anthropic\n"
                        "  LLM_API_URL=https://api.anthropic.com/v1/messages\n"
                        "  LLM_MODEL=claude-sonnet-4-20250514 (or your chosen Claude model)\n"
                        "Without these settings, the LLM client will report itself as unavailable "
                        "and fall back to deterministic mode."
                    )
                else:
                    # User has explicitly set LLM_PROVIDER — respect that
                    self.api_url = (api_url or os.getenv(
                        "LLM_API_URL",
                        "https://api.anthropic.com/v1/messages",
                    )) or ""
            else:
                _known_prefix = False
                self.api_url = (api_url or os.getenv(
                    "LLM_API_URL",
                    "https://api.openai.com/v1/chat/completions"
                    if self.provider == "openai"
                    else "",
                )) or ""

            if not _known_prefix:
                logger.warning(
                    "LLM API key prefix does not match any known provider pattern "
                    "(sk-or-, sk-proj-, sk-, AIzaSy, AQ., sk-ant-, ul_). "
                    "Set LLM_PROVIDER and LLM_API_URL explicitly if the auto-detected "
                    "provider '%s' is incorrect.",
                    self.provider,
                )
        elif not self.api_key:
            self.api_url = (api_url or os.getenv(
                "LLM_API_URL",
                "https://api.openai.com/v1/chat/completions"
                if self.provider == "openai"
                else "",
            )) or ""
        else:
            # Endpoint declared explicitly (driver handoff or caller argument):
            # keep it. Re-deriving the route from the key's prefix here is what
            # used to send a planner-chosen model to some other provider's URL.
            logger.debug(
                "LLM endpoint supplied explicitly; keeping provider=%s url=%s",
                self.provider,
                self.api_url,
            )

        # OpenAI SDK client (lazy init)
        self._openai_client = None
        self._async_openai_client = None
        self._has_anthropic_key_without_config = False



        # Rate limiting: max 60 requests per minute per provider
        # Uses Redis sorted-set sliding window for cross-worker coordination.
        # Falls back to in-process rate limiter when Redis is unavailable.
        self._rate_limit_max = 60
        self._rate_limit_window = 60.0
        self._request_timestamps: list[float] = []
        self._redis_url = redis_url
        # Lazy Redis clients for rate limiter — initialized once, reused across calls
        self._redis_client = None
        self._redis_async_client = None

        # Circuit breaker: after N consecutive failures, skip calls for cooldown
        # threshold is set to max_retries + 1 so the circuit opens when all
        # retry attempts are exhausted (default: max_retries=2 → threshold=3)
        self._circuit_failures = 0
        self._circuit_open_until = 0.0
        self._circuit_threshold = max_retries + 1
        self._circuit_cooldown = 30.0
        self._circuit_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        # Ordered provider failover list (explicit arg, then
        # LLM_FALLBACK_PROVIDERS / LLM_FALLBACK_MODELS environment config).
        self._fallbacks: list[dict[str, Any]] = self._resolve_fallbacks(fallbacks)

    def _resolve_fallbacks(
        self, explicit: list[dict[str, Any]] | None = None
    ) -> list[dict[str, Any]]:
        """Resolve the ordered fallback provider list.

        Accepts an explicit list or configuration:
        * ``LLM_FALLBACK_PROVIDERS`` JSON array of objects with ``model`` and
          ``api_url`` (or a custom-model ``name``), optional ``provider``,
          ``api_key`` / ``api_key_env``.
        * ``LLM_FALLBACK_MODELS`` / ``LLM_FALLBACK_PROVIDERS`` comma-separated
          names from ``config/custom_models.json``.
        """
        raw = explicit
        source = "argument"
        if raw is None:
            env_value = (
                os.getenv("LLM_FALLBACK_PROVIDERS")
                or os.getenv("LLM_FALLBACK_MODELS")
                or ""
            ).strip()
            if not env_value:
                return []
            source = "environment"
            if env_value.startswith("["):
                try:
                    raw = json.loads(env_value)
                except ValueError as exc:
                    raise ValueError(
                        f"LLM_FALLBACK_PROVIDERS is not valid JSON: {exc}"
                    ) from exc
                if not isinstance(raw, list):
                    raise ValueError("LLM_FALLBACK_PROVIDERS must be a JSON array")
            else:
                raw = [part.strip() for part in env_value.split(",") if part.strip()]
        targets: list[dict[str, Any]] = []
        for item in raw or []:
            if isinstance(item, str):
                name = item.strip()
                entry = resolve_custom_model(name) if name else None
                if entry is None:
                    raise ValueError(
                        f"fallback model {name!r} ({source}) is not registered in "
                        "config/custom_models.json; define it or use a JSON provider object"
                    )
                key = resolve_custom_model_key(entry) or resolve_llm_api_key()
                targets.append(
                    {
                        "provider": "generic",
                        "model": entry.model,
                        "api_url": chat_completions_url(entry.base_url),
                        "api_key": key or "",
                    }
                )
                continue
            if not isinstance(item, dict):
                raise ValueError(
                    f"fallback provider entries ({source}) must be objects or custom-model names"
                )
            entry_name = str(item.get("name") or "").strip()
            registered = resolve_custom_model(entry_name) if entry_name else None
            model_name = str(item.get("model") or "").strip() or (
                registered.model if registered else ""
            )
            base_url = str(item.get("base_url") or item.get("baseUrl") or "").strip()
            api_url = str(item.get("api_url") or item.get("apiUrl") or "").strip()
            if not api_url and registered is not None:
                api_url = chat_completions_url(registered.base_url)
            if not api_url and base_url:
                api_url = chat_completions_url(base_url)
            if not model_name or not api_url:
                raise ValueError(
                    f"fallback provider entry ({source}) needs model and api_url/base_url or a registered name"
                )
            api_key = str(item.get("api_key") or item.get("apiKey") or "").strip()
            if not api_key:
                env_name = str(item.get("api_key_env") or "").strip()
                if env_name:
                    api_key = (os.getenv(env_name) or "").strip()
            if not api_key and registered is not None:
                api_key = resolve_custom_model_key(registered) or ""
            if not api_key:
                api_key = resolve_llm_api_key() or ""
            targets.append(
                {
                    "provider": str(item.get("provider") or "generic"),
                    "model": model_name,
                    "api_url": api_url,
                    "api_key": api_key,
                }
            )
        return targets

    def _load_key_from_db(self) -> str | None:
        """
        Load API key from the user_settings database table.

        When user_email is set (M-v5-01), the lookup is scoped to that user only,
        preventing cross-tenant billing leakage. When user_email is not set,
        falls back to unscoped lookup with a warning.

        Returns:
            API key string if found, None otherwise.
        """
        try:
            from database.connection import db_cursor

            key_names = ("openrouter_api_key", "openai_api_key", "llm_api_key")

            if getattr(self, "_user_email", None):
                # Tenant-scoped lookup (M-v5-01): only return this user's key
                with db_cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT key, value
                        FROM user_settings
                        WHERE user_email = %s
                          AND key = ANY(%s)
                          AND value IS NOT NULL
                          AND value != ''
                        ORDER BY updated_at DESC
                        LIMIT 1
                        """,
                        (self._user_email, list(key_names)),
                    )
                    row = cursor.fetchone()
                    if row and row[1] and len(str(row[1])) > 10:
                        logger.info(
                            "Loaded API key from database for user %s (redacted)",
                            self._user_email,
                        )
                        return row[1]
                return None

            # Unscoped fallback (legacy): first valid key across ALL users.
            # Warn loudly — the caller should pass user_email for tenant-scoped
            # lookup (M-v5-01) to avoid cross-tenant billing leakage.
            logger.warning(
                "Loading API key from database WITHOUT user scoping — pass "
                "user_email to LLMClient for tenant-scoped lookup (M-v5-01)."
            )
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    SELECT DISTINCT ON (key) key, value
                    FROM user_settings
                    WHERE key = ANY(%s)
                      AND value IS NOT NULL
                      AND value != ''
                    ORDER BY key, updated_at DESC
                    """,
                    (list(key_names),),
                )
                for row in cursor.fetchall():
                    if len(row) > 1 and row[1] and len(str(row[1])) > 10:
                        logger.info("Loaded API key from database (redacted)")
                        return row[1]
            return None
        except Exception as e:
            logger.debug("Could not load API key from database settings: %s", e)
            return None

    def _load_key_from_redis(self, redis_url: str | None = None) -> str | None:
        """
        Load API key from Redis, where the UI Settings page stores it.

        When user_email is set (M-v5-01), looks up the exact key for that user:
        settings:{user_email}:openrouter_api_key. When not set, falls back to
        scanning all settings:*:openrouter_api_key keys (cross-tenant risk).

        Args:
            redis_url: Redis URL. Defaults to REDIS_URL env var.

        Returns:
            API key string if found, None otherwise.
        """
        redis_url = redis_url or os.getenv("REDIS_URL")
        if not redis_url:
            return None

        try:
            import redis as redis_module

            r = redis_module.from_url(
                redis_url, socket_connect_timeout=3, socket_timeout=3
            )

            # Try multiple key patterns in priority order
            key_patterns = [
                "gemini_api_key",
                "openrouter_api_key",
                "openai_api_key",
                "llm_api_key",
            ]

            if getattr(self, "_user_email", None):
                # Tenant-scoped lookup (M-v5-01): exact key for this user
                for pattern in key_patterns:
                    key = f"settings:{self._user_email}:{pattern}"
                    value = r.get(key)
                    if (
                        value
                        and isinstance(value, (str, bytes))
                        and len(str(value)) > 10
                    ):
                        api_key = value.decode() if isinstance(value, bytes) else value
                        logger.info(
                            "Loaded API key from Redis for user %s (redacted)",
                            self._user_email,
                        )
                        return api_key
            logger.debug("No API key found in Redis settings")
            return None

        except Exception as e:
            logger.debug("Could not load API key from Redis: %s", e)
            return None

    def _get_openai_client(self):
        """Lazy-init OpenAI client."""
        if self._openai_client is None and self.api_key:
            try:
                from openai import AsyncOpenAI, OpenAI

                self._openai_client = OpenAI(api_key=self.api_key)
                self._async_openai_client = AsyncOpenAI(api_key=self.api_key)
            except ImportError:
                logger.warning("openai package not installed, falling back to HTTP API")
                self.provider = "generic"
        return self._openai_client

    def _build_messages(self, system_prompt: str, user_prompt: str) -> list[dict]:
        """Build messages list for chat completion."""
        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    def _get_redis(self):
        """Lazy-init sync Redis client, reused across all rate-limit checks."""
        if self._redis_client is None and self._redis_url:
            import redis as redis_module

            self._redis_client = redis_module.from_url(
                self._redis_url, socket_connect_timeout=1, socket_timeout=1
            )
        return self._redis_client

    async def _get_redis_async(self):
        """Lazy-init async Redis client, reused across all rate-limit checks."""
        if self._redis_async_client is None and self._redis_url:
            import redis.asyncio as aioredis

            self._redis_async_client = await aioredis.from_url(
                self._redis_url, socket_connect_timeout=1, socket_timeout=1
            )
        return self._redis_async_client

    def _check_rate_limit(self):
        """Rate limiter: max 60 requests/min per provider.

        Uses Redis sorted-set sliding window for cross-worker coordination.
        Falls back to in-process rate limiter when Redis is unavailable.
        """
        now = time.time()
        window_start = now - self._rate_limit_window

        # Try Redis-based rate limiter first for cross-worker coordination
        r = self._get_redis()
        if r is not None:
            try:
                import uuid

                rate_key = f"llm_rate:{self.provider}"

                # Remove timestamps outside the window
                r.zremrangebyscore(rate_key, 0, window_start)

                # Count requests in window
                count = r.zcount(rate_key, window_start, now)

                if count >= self._rate_limit_max:
                    # Get earliest timestamp to calculate sleep time
                    earliest = r.zrange(rate_key, 0, 0, withscores=True)
                    if earliest:
                        sleep_time = earliest[0][1] + self._rate_limit_window - now
                        if sleep_time > 0:
                            logger.warning(
                                "LLM rate limit hit (cross-worker) — sleeping %.1fs",
                                sleep_time,
                            )
                            time.sleep(sleep_time)

                # Record this request
                member = f"{uuid.uuid4()}:{now}"
                r.zadd(rate_key, {member: now})
                r.expire(rate_key, int(self._rate_limit_window) + 10)
                return
            except (ConnectionError, OSError, ValueError) as e:
                logger.debug(
                    "Redis rate limiter unavailable — falling back to in-process: %s", e
                )

        # Fallback: in-process rate limiter
        with self._rate_lock:
            self._request_timestamps = [
                t for t in self._request_timestamps if t > window_start
            ]
            if len(self._request_timestamps) >= self._rate_limit_max:
                sleep_time = self._request_timestamps[0] + self._rate_limit_window - now
                if sleep_time > 0:
                    logger.warning(
                        "LLM rate limit hit (in-process) — sleeping %.1fs", sleep_time
                    )
                    time.sleep(sleep_time)
            self._request_timestamps.append(now)

    async def _check_rate_limit_async(self):
        """Async rate limiter: sleeps with asyncio.sleep instead of time.sleep."""
        now = time.time()
        window_start = now - self._rate_limit_window

        # Try Redis-based rate limiter first for cross-worker coordination
        r = await self._get_redis_async()
        if r is not None:
            try:
                import uuid

                rate_key = f"llm_rate:{self.provider}"

                await r.zremrangebyscore(rate_key, 0, window_start)
                count = await r.zcount(rate_key, window_start, now)

                if count >= self._rate_limit_max:
                    earliest = await r.zrange(rate_key, 0, 0, withscores=True)
                    if earliest:
                        sleep_time = earliest[0][1] + self._rate_limit_window - now
                        if sleep_time > 0:
                            logger.warning(
                                "LLM rate limit hit (cross-worker) — sleeping %.1fs",
                                sleep_time,
                            )
                            await asyncio.sleep(sleep_time)

                member = f"{uuid.uuid4()}:{now}"
                await r.zadd(rate_key, {member: now})
                await r.expire(rate_key, int(self._rate_limit_window) + 10)
                return
            except (ConnectionError, OSError, ValueError) as e:
                logger.debug(
                    "Redis rate limiter unavailable — falling back to in-process: %s", e
                )

        # Fallback: in-process rate limiter
        with self._rate_lock:
            self._request_timestamps = [
                t for t in self._request_timestamps if t > window_start
            ]
            if len(self._request_timestamps) >= self._rate_limit_max:
                sleep_time = self._request_timestamps[0] + self._rate_limit_window - now
                if sleep_time > 0:
                    logger.warning(
                        "LLM rate limit hit (in-process) — sleeping %.1fs", sleep_time
                    )
                    await asyncio.sleep(sleep_time)
            self._request_timestamps.append(now)

    # ── Core LLM helpers (Gap 9.1: extracted from duplicated chat/chat_sync/chat_async) ──

    @staticmethod
    def _parse_response_text(data: dict) -> str:
        """Extract response text; classify refusals and empty completions.

        HTTP 200 with no choices, a refusal field, a content-filter finish or
        empty text raises LLMProviderRefusal (typed outcome for failover and
        diagnostics) instead of falling through to JSON parsing.
        """
        if not isinstance(data, dict):
            raise LLMProviderRefusal(
                "provider returned a non-object response body", reason="bad_response"
            )
        if "choices" in data:
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices:
                raise LLMProviderRefusal(
                    "provider returned HTTP 200 with no choices", reason="empty_choices"
                )
            choice = choices[0] if isinstance(choices[0], dict) else {}
            message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
            refusal = message.get("refusal") if isinstance(message, dict) else None
            if isinstance(refusal, str) and refusal.strip():
                raise LLMProviderRefusal(
                    f"provider refused: {refusal.strip()[:200]}", reason="refusal_text"
                )
            finish = str(choice.get("finish_reason") or "").lower()
            if finish == "content_filter":
                raise LLMProviderRefusal(
                    "provider refused: finish_reason=content_filter", reason="content_filter"
                )
            text = message.get("content") if message else choice.get("text", "")
            if text is None:
                text = ""
            text = str(text)
            if _looks_like_refusal(text):
                raise LLMProviderRefusal(
                    f"provider refused: {text.strip()[:200]}", reason="refusal_text"
                )
            if not text.strip():
                raise LLMProviderRefusal(
                    "provider returned an empty completion", reason="empty_completion"
                )
            return text
        if "content" in data:
            text = str(data.get("content") or "")
            if _looks_like_refusal(text):
                raise LLMProviderRefusal(
                    f"provider refused: {text.strip()[:200]}", reason="refusal_text"
                )
            if not text.strip():
                raise LLMProviderRefusal(
                    "provider returned an empty completion", reason="empty_completion"
                )
            return text
        return str(data)

    @staticmethod
    def _compute_cost(input_tokens: int, output_tokens: int) -> float:
        """Compute USD cost from token counts."""
        return (
            (input_tokens / 1000 * LLM_AGENT_COST_PER_1K_INPUT)
            + (output_tokens / 1000 * LLM_AGENT_COST_PER_1K_OUTPUT)
        )

    @staticmethod
    def _effective_max_tokens(requested: int) -> int:
        """Apply the configured output floor.

        Reasoning models spend completion tokens on hidden reasoning before
        emitting content, so Argus's small per-call caps can produce an empty
        response. ``LLM_MAX_TOKENS`` sets a floor; a caller asking for more
        keeps its larger value.
        """
        try:
            configured = int(os.getenv("LLM_MAX_TOKENS", "") or 0)
        except (TypeError, ValueError):
            configured = 0
        return max(requested, configured) if configured > 0 else requested

    def _check_circuit_breaker(self) -> None:
        """Check circuit breaker state. Raises LLMUnavailableError if open."""
        with self._circuit_lock:
            if self._circuit_failures >= self._circuit_threshold:
                if time.time() < self._circuit_open_until:
                    raise LLMUnavailableError(
                        f"LLM circuit breaker open — skipping call for "
                        f"{self._circuit_open_until - time.time():.0f}s "
                        f"({self._circuit_failures} consecutive failures)"
                    )
                self._circuit_failures = 0

    def _increment_circuit_breaker(self) -> None:
        """Record a failure and open circuit if threshold reached."""
        with self._circuit_lock:
            self._circuit_failures += 1
            if self._circuit_failures >= self._circuit_threshold:
                self._circuit_open_until = time.time() + self._circuit_cooldown
                logger.warning(
                    "LLM circuit breaker OPEN after %d failures — cooling down for %.0fs",
                    self._circuit_failures,
                    self._circuit_cooldown,
                )

    def _extract_usage_and_cost(self, response) -> tuple[int, int, float]:
        """Extract input_tokens, output_tokens, and cost from an OpenAI SDK response."""
        usage = response.usage
        input_tokens = usage.prompt_tokens if usage else 0
        output_tokens = usage.completion_tokens if usage else 0
        cost = self._compute_cost(input_tokens, output_tokens)
        return input_tokens, output_tokens, cost

    def _extract_usage_and_cost_from_dict(self, data: dict) -> tuple[int, int, float]:
        """Extract input_tokens, output_tokens, and cost from an HTTP API response dict."""
        if "usage" in data:
            input_tokens = data["usage"].get("prompt_tokens", 0)
            output_tokens = data["usage"].get("completion_tokens", 0)
        else:
            input_tokens, output_tokens = 0, 0
        cost = self._compute_cost(input_tokens, output_tokens)
        return input_tokens, output_tokens, cost

    def _build_llm_response_from_sdk(self, response, start: float) -> LLMResponse:
        """Build an LLMResponse from an OpenAI SDK response (guarded choices)."""
        choices = getattr(response, "choices", None)
        if not isinstance(choices, (list, tuple)) or not choices:
            raise LLMProviderRefusal(
                "provider returned HTTP 200 with no choices", reason="empty_choices"
            )
        choice = choices[0]
        message = getattr(choice, "message", None)
        refusal = getattr(message, "refusal", None) if message is not None else None
        if isinstance(refusal, str) and refusal.strip():
            raise LLMProviderRefusal(
                f"provider refused: {refusal.strip()[:200]}", reason="refusal_text"
            )
        finish = getattr(choice, "finish_reason", None)
        if str(finish or "").lower() == "content_filter":
            raise LLMProviderRefusal(
                "provider refused: finish_reason=content_filter", reason="content_filter"
            )
        text = getattr(message, "content", None) if message is not None else None
        if text is None:
            text = ""
        text = str(text)
        if _looks_like_refusal(text):
            raise LLMProviderRefusal(
                f"provider refused: {text.strip()[:200]}", reason="refusal_text"
            )
        if not text.strip():
            raise LLMProviderRefusal(
                "provider returned an empty completion", reason="empty_completion"
            )
        input_tokens, output_tokens, cost = self._extract_usage_and_cost(response)
        return LLMResponse(
            text=text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost,
        )

    def _build_llm_response_from_http(
        self, data: dict, start: float
    ) -> LLMResponse:
        """Build an LLMResponse from an HTTP API response dict."""
        input_tokens, output_tokens, cost = self._extract_usage_and_cost_from_dict(data)
        text = self._parse_response_text(data)
        return LLMResponse(
            text=text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost,
        )

    @staticmethod
    def _is_context_overflow_error(e: Exception) -> bool:
        """Whether a provider error is a context-window overflow (HTTP 400)."""
        message = str(e).lower()
        try:
            body = getattr(e, "response", None)
            if body is not None:
                text = getattr(body, "text", None)
                if isinstance(text, str):
                    message += " " + text.lower()
                try:
                    message += " " + json.dumps(body.json(), default=str).lower()
                except Exception:  # noqa: BLE001 - body may not be JSON
                    pass
        except Exception:  # noqa: BLE001 - classification must not fail
            pass
        markers = (
            "maximum context length",
            "context_length_exceeded",
            "context length exceeded",
            "context window",
            "maximum number of tokens",
            "prompt is too long",
            "input is too long",
            "reduce the length of the messages",
            "too many tokens",
        )
        return any(marker in message for marker in markers)

    def _trim_messages_for_context(
        self, messages: list[dict], max_tokens: int
    ) -> list[dict]:
        """Trim conversation history to fit the model budget via context_budget."""
        from runtime.context_budget import ContextBudget, estimate_tokens

        budget = ContextBudget.for_model(self.model, output_tokens=max_tokens)
        usable = max(256, int(budget.usable * 0.85))
        total = sum(estimate_tokens(str(m.get("content") or "")) for m in messages)
        target = usable if total > usable else max(256, total // 2)

        system_msg = None
        rest = list(messages)
        if rest and str(rest[0].get("role") or "") == "system":
            system_msg = dict(rest[0])
            rest = rest[1:]
        system_budget = 0
        if system_msg is not None:
            system_text = str(system_msg.get("content") or "")
            system_cost = estimate_tokens(system_text)
            system_budget = min(system_cost, max(64, target // 4))
            if system_cost > system_budget:
                max_chars = max(200, system_budget * 4)
                system_msg["content"] = system_text[:max_chars] + "\n...[truncated]"
            else:
                system_budget = system_cost
        remaining = max(96, target - system_budget)
        kept: list[dict] = []
        used = 0
        for item in reversed(rest):
            content = str(item.get("content") or "")
            cost = estimate_tokens(content)
            if used + cost > remaining:
                if kept:
                    break
                max_chars = max(200, remaining * 4)
                clipped = dict(item)
                clipped["content"] = content[:max_chars] + "\n...[truncated]"
                kept.append(clipped)
                break
            kept.append(item)
            used += cost
        kept.reverse()
        trimmed: list[dict] = []
        if system_msg is not None:
            trimmed.append(system_msg)
        trimmed.extend(kept)
        if not trimmed:
            last = rest[-1] if rest else (messages[-1] if messages else {"role": "user", "content": ""})
            fallback = dict(last)
            fallback["content"] = str(fallback.get("content") or "")[: max(200, remaining * 4)]
            trimmed = [fallback]
        return trimmed

    def _invoke_target_sync(
        self,
        target: dict[str, Any],
        messages: list[dict],
        temperature: float,
        max_tokens: int,
        response_format: dict | None,
        timeout: int,
    ) -> LLMResponse:
        """Perform one request to a provider target (primary or fallback)."""
        start = time.time()
        is_primary = bool(target.get("primary"))
        model_name = str(target.get("model") or self.model)
        if (
            is_primary
            and self.provider == "openai"
            and self._get_openai_client()
        ):
            kwargs: dict = {
                "model": model_name,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "timeout": timeout,
            }
            if response_format:
                kwargs["response_format"] = response_format
            if self._openai_client is None:
                raise LLMUnavailableError(
                    "OpenAI client not initialized — fall back to HTTP API"
                )
            response = self._openai_client.chat.completions.create(**kwargs)
            return self._build_llm_response_from_sdk(response, start)

        import certifi
        import httpx

        payload: dict = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if response_format:
            payload["response_format"] = response_format
        api_url = str(target.get("api_url") or "")
        api_key = str(target.get("api_key") or "")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        with httpx.Client(timeout=timeout, verify=certifi.where()) as client:
            resp = client.post(api_url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        return self._build_llm_response_from_http(data, start)

    async def _invoke_target_async(
        self,
        target: dict[str, Any],
        messages: list[dict],
        temperature: float,
        max_tokens: int,
        response_format: dict | None,
        timeout: int,
    ) -> LLMResponse:
        """Async variant of _invoke_target_sync."""
        start = time.time()
        is_primary = bool(target.get("primary"))
        model_name = str(target.get("model") or self.model)
        if (
            is_primary
            and self.provider == "openai"
            and self._get_openai_client()
        ):
            kwargs: dict = {
                "model": model_name,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "timeout": timeout,
            }
            if response_format:
                kwargs["response_format"] = response_format
            if self._async_openai_client is None:
                raise LLMUnavailableError(
                    "Async OpenAI client not initialized — fall back to HTTP API"
                )
            response = await asyncio.wait_for(
                self._async_openai_client.chat.completions.create(**kwargs),
                timeout=timeout,
            )
            return self._build_llm_response_from_sdk(response, start)

        import certifi
        import httpx

        payload: dict = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if response_format:
            payload["response_format"] = response_format
        api_url = str(target.get("api_url") or "")
        api_key = str(target.get("api_key") or "")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        async with httpx.AsyncClient(timeout=timeout, verify=certifi.where()) as client:
            resp = await client.post(api_url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        return self._build_llm_response_from_http(data, start)

    def _call_targets(self) -> list[dict[str, Any]]:
        """Ordered call targets: primary direct endpoint, then fallbacks."""
        targets: list[dict[str, Any]] = []
        if not self._uses_opencode_server:
            targets.append(
                {
                    "primary": True,
                    "provider": self.provider,
                    "model": self.model,
                    "api_url": self.api_url,
                    "api_key": self.api_key or "",
                }
            )
        for item in self._fallbacks:
            targets.append({**item, "primary": False})
        return targets

    def _log_llm_complete(
        self, start: float, tokens: int = 0, cost: float = 0.0
    ) -> None:
        """Log successful LLM completion."""
        from utils.logging_utils import ScanLogger

        slog = ScanLogger("llm_client")
        duration_ms = int((time.time() - start) * 1000)
        slog.llm_complete(self.model, duration_ms=duration_ms, tokens=tokens, cost=cost)

    async def _call_llm_core_async(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
        timeout: int | None = None,
    ) -> LLMResponse:
        """Shared core for async LLM calls with retry, circuit breaker, and rate limiting.

        Gap 9.1: Consolidates the retry loop, circuit breaker, rate limiting,
        and response parsing that was duplicated across chat(), chat_sync(),
        and chat_async(). Returns structured LLMResponse with token/cost tracking.
        """
        slog = ScanLogger("llm_client")
        action_desc = messages[0].get("content", "")[:60] if messages else "chat"
        slog.llm_start(self.model, action_desc)

        max_tokens = self._effective_max_tokens(max_tokens)

        if not self.is_available():
            raise LLMUnavailableError("LLM client not configured (no API key)")

        self._check_circuit_breaker()
        await self._check_rate_limit_async()

        if self._uses_opencode_server:
            # The server is a plain synchronous HTTP API and the client for it
            # blocks, so keep it off the event loop.
            try:
                return await asyncio.to_thread(
                    self._call_opencode_server_sync,
                    messages,
                    temperature,
                    max_tokens,
                    response_format,
                    timeout,
                )
            except LLMUnavailableError as exc:
                if not self._fallbacks or not (
                    getattr(exc, "retryable", False)
                    or isinstance(exc, LLMProviderRefusal)
                    or self._is_context_overflow_error(exc)
                ):
                    raise
                logger.warning(
                    "OpenCode server failed; trying %d fallback provider(s): %s",
                    len(self._fallbacks), exc,
                )

        req_timeout = timeout or 30
        start = time.time()
        last_error: Exception | None = None
        targets = self._call_targets()
        if not targets:
            raise LLMUnavailableError("LLM client has no callable provider target")

        for target_index, target in enumerate(targets):
            if target_index > 0:
                logger.warning(
                    "LLM primary call failed; trying fallback %d/%d: model=%s url=%s",
                    target_index, len(targets) - 1, target.get("model"), target.get("api_url"),
                )
            current_messages = list(messages)
            attempt = 0
            context_retried = False
            target_error: Exception | None = None
            while attempt <= self.max_retries:
                try:
                    result = await self._invoke_target_async(
                        target, current_messages, temperature, max_tokens,
                        response_format, req_timeout,
                    )
                    self._circuit_failures = 0
                    self._log_llm_complete(
                        start, tokens=result.input_tokens + result.output_tokens, cost=result.cost_usd
                    )
                    return result
                except LLMProviderRefusal as e:
                    target_error = e
                    last_error = e
                    logger.warning(
                        "LLM chat_async provider refusal (target=%s): %s",
                        target.get("model"), e,
                    )
                    break
                except LLMUnavailableError:
                    raise
                except Exception as e:
                    target_error = e
                    last_error = e
                    if self._is_context_overflow_error(e):
                        if not context_retried:
                            context_retried = True
                            trimmed = self._trim_messages_for_context(current_messages, max_tokens)
                            if trimmed:
                                current_messages = trimmed
                                logger.warning(
                                    "LLM context overflow; retrying once with trimmed messages (%d -> %d)",
                                    len(messages), len(current_messages),
                                )
                                continue
                        logger.warning(
                            "LLM context overflow persisted for %s; trying next target",
                            target.get("model"),
                        )
                        break
                    if not self._is_retryable_error(e):
                        # Permanent client-side error (400/401/403/validation) —
                        # retrying cannot succeed and only burns provider quota.
                        # Do NOT trip the circuit breaker: this is a config error,
                        # not an availability problem, and wedging the circuit
                        # would take down otherwise-healthy LLM features.
                        logger.warning(
                            "LLM chat_async non-retryable error (no retry): %s", e
                        )
                        raise LLMUnavailableError(
                            f"LLM call failed (non-retryable): {e}"
                        ) from e
                    self._increment_circuit_breaker()
                    logger.warning(
                        "LLM chat_async attempt %d failed: %s", attempt + 1, e
                    )
                    if attempt < self.max_retries:
                        if (
                            self._circuit_open_until
                            and time.time() < self._circuit_open_until
                        ):
                            logger.warning(
                                "Circuit breaker still open — aborting retries"
                            )
                            break
                        await asyncio.sleep(self._backoff_delay(attempt, e))
                    attempt += 1
            if target_index < len(targets) - 1 and target_error is not None:
                continue

        if len(targets) > 1:
            raise LLMUnavailableError(
                f"LLM call failed across {len(targets)} provider targets: {last_error}"
            )
        raise LLMUnavailableError(
            f"LLM call failed after {self.max_retries + 1} retries: {last_error}"
        )

    def _call_llm_core_sync(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
        timeout: int | None = None,
    ) -> LLMResponse:
        """Sync equivalent of _call_llm_core_async.

        Gap 9.1: Consolidates the retry loop, circuit breaker, rate limiting,
        and response parsing that was duplicated across all three chat methods.
        """
        slog = ScanLogger("llm_client")
        action_desc = messages[0].get("content", "")[:60] if messages else "chat_sync"
        slog.llm_start(self.model, action_desc)

        max_tokens = self._effective_max_tokens(max_tokens)

        if not self.is_available():
            raise LLMUnavailableError("LLM client not configured (no API key)")

        self._check_circuit_breaker()
        self._check_rate_limit()

        if self._uses_opencode_server:
            try:
                return self._call_opencode_server_sync(
                    messages, temperature, max_tokens, response_format, timeout
                )
            except LLMUnavailableError as exc:
                if not self._fallbacks or not (
                    getattr(exc, "retryable", False)
                    or isinstance(exc, LLMProviderRefusal)
                    or self._is_context_overflow_error(exc)
                ):
                    raise
                logger.warning(
                    "OpenCode server failed; trying %d fallback provider(s): %s",
                    len(self._fallbacks), exc,
                )

        req_timeout = timeout or 30
        start = time.time()
        last_error: Exception | None = None
        targets = self._call_targets()
        if not targets:
            raise LLMUnavailableError("LLM client has no callable provider target")

        for target_index, target in enumerate(targets):
            if target_index > 0:
                logger.warning(
                    "LLM primary call failed; trying fallback %d/%d: model=%s url=%s",
                    target_index, len(targets) - 1, target.get("model"), target.get("api_url"),
                )
            current_messages = list(messages)
            attempt = 0
            context_retried = False
            target_error: Exception | None = None
            while attempt <= self.max_retries:
                try:
                    result = self._invoke_target_sync(
                        target, current_messages, temperature, max_tokens,
                        response_format, req_timeout,
                    )
                    self._circuit_failures = 0
                    self._log_llm_complete(
                        start, tokens=result.input_tokens + result.output_tokens, cost=result.cost_usd
                    )
                    return result
                except LLMProviderRefusal as e:
                    target_error = e
                    last_error = e
                    logger.warning(
                        "LLM chat_sync provider refusal (target=%s): %s",
                        target.get("model"), e,
                    )
                    break
                except LLMUnavailableError:
                    raise
                except Exception as e:
                    target_error = e
                    last_error = e
                    if self._is_context_overflow_error(e):
                        if not context_retried:
                            context_retried = True
                            trimmed = self._trim_messages_for_context(current_messages, max_tokens)
                            if trimmed:
                                current_messages = trimmed
                                logger.warning(
                                    "LLM context overflow; retrying once with trimmed messages (%d -> %d)",
                                    len(messages), len(current_messages),
                                )
                                continue
                        logger.warning(
                            "LLM context overflow persisted for %s; trying next target",
                            target.get("model"),
                        )
                        break
                    if not self._is_retryable_error(e):
                        # Permanent client-side error (400/401/403/validation) —
                        # retrying cannot succeed and only burns provider quota.
                        # Do NOT trip the circuit breaker: this is a config error,
                        # not an availability problem, and wedging the circuit
                        # would take down otherwise-healthy LLM features.
                        logger.warning(
                            "LLM chat_sync non-retryable error (no retry): %s", e
                        )
                        raise LLMUnavailableError(
                            f"LLM call failed (non-retryable): {e}"
                        ) from e
                    self._increment_circuit_breaker()
                    logger.warning(
                        "LLM chat_sync attempt %d failed: %s", attempt + 1, e
                    )
                    if attempt < self.max_retries:
                        if (
                            self._circuit_open_until
                            and time.time() < self._circuit_open_until
                        ):
                            logger.warning(
                                "Circuit breaker still open — aborting retries"
                            )
                            break
                        time.sleep(self._backoff_delay(attempt, e))
                    attempt += 1
            if target_index < len(targets) - 1 and target_error is not None:
                continue

        if len(targets) > 1:
            raise LLMUnavailableError(
                f"LLM call failed across {len(targets)} provider targets: {last_error}"
            )
        raise LLMUnavailableError(
            f"LLM call failed after {self.max_retries + 1} retries: {last_error}"
        )

    def _call_opencode_server_sync(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
        timeout: int | None = None,
    ) -> LLMResponse:
        """Make the call through the local OpenCode server.

        OpenCode's own gateways refuse direct calls from this source tree
        (docs/DEMO-READINESS-PLAN.md, blocker B9), so this transport asks a
        local ``opencode serve`` to make the call with its own credentials.

        Timing differs sharply from the direct transports — a free-tier call
        takes 30-95s — so only failures flagged ``retryable`` by the server
        client are retried. A refusal that will repeat identically is raised on
        the first attempt rather than after three minutes of quota.
        """
        # Imported here, not at module scope: opencode_server_client imports
        # LLMResponse from this module, so a top-level import would be circular.
        from opencode_server_client import (
            DEFAULT_TIMEOUT_SECONDS,
            OpencodeServerClient,
            OpencodeServerError,
        )

        config = self._run_config
        client = OpencodeServerClient(
            base_url=config.base_url,
            model=config.model_id or config.model,
            provider_id=config.provider_id,
            directory=config.directory,
            timeout=timeout or DEFAULT_TIMEOUT_SECONDS,
        )

        start = time.time()
        last_error: Exception | None = None

        for attempt in range(self.max_retries + 1):
            try:
                result = client.chat(
                    messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    response_format=response_format,
                )
            except OpencodeServerError as e:
                last_error = e
                if not e.retryable:
                    # A config or provider error, not an availability problem:
                    # retrying cannot help and wedging the breaker would take
                    # down healthy LLM features (same policy as the direct
                    # transports).
                    logger.warning(
                        "OpenCode server call failed (not retryable): %s", e
                    )
                    raise
                self._increment_circuit_breaker()
                logger.warning(
                    "OpenCode server attempt %d failed: %s", attempt + 1, e
                )
                if attempt < self.max_retries:
                    if (
                        self._circuit_open_until
                        and time.time() < self._circuit_open_until
                    ):
                        logger.warning("Circuit breaker still open — aborting retries")
                        break
                    time.sleep(self._backoff_delay(attempt, e))
                continue

            self._circuit_failures = 0
            self._log_llm_complete(
                start,
                tokens=result.input_tokens + result.output_tokens,
                cost=result.cost_usd,
            )
            return result

        raise LLMUnavailableError(
            f"OpenCode server call failed after {self.max_retries + 1} "
            f"attempts: {last_error}"
        )

    # ── Retry classification ────────────────────────────────────────────

    @staticmethod
    def _is_retryable_error(e: Exception) -> bool:
        """Classify whether an LLM call error is worth retrying.

        Retryable: network timeouts/connection failures, HTTP 5xx, HTTP 429
        (rate limit). Permanent: HTTP 4xx client errors (400/401/403/404/422)
        and anything else — retrying them only burns quota and delays real
        diagnosis.

        Duck-types against both httpx (``e.response.status_code``) and the
        OpenAI SDK (``e.status_code``) error shapes without hard module-level
        imports.
        """
        resp = getattr(e, "response", None)
        status = getattr(resp, "status_code", None)
        if status is None:
            status = getattr(e, "status_code", None)
        if status is not None:
            try:
                return int(status) == 429 or int(status) >= 500
            except (TypeError, ValueError):
                return False
        # Network-level failures (httpx TimeoutException/ConnectError, OSError…).
        # Also covers the OpenAI SDK's openai.APIConnectionError / APITimeoutError
        # (no .status_code, not OSError subclasses) — exactly the failures retries
        # exist for.
        return isinstance(e, (OSError, ConnectionError)) or type(e).__name__ in (
            "TimeoutException",
            "ConnectError",
            "ConnectTimeout",
            "ReadTimeout",
            "RemoteProtocolError",
            "NetworkError",
            "APIConnectionError",
            "APITimeoutError",
        )

    @staticmethod
    def _retry_after_seconds(e: Exception) -> float | None:
        """Honor a ``Retry-After`` header on 429 responses, if present."""
        headers = getattr(getattr(e, "response", None), "headers", None)
        if not headers:
            headers = getattr(e, "headers", None)
        if headers:
            value = headers.get("Retry-After")
            if value:
                try:
                    return min(float(value), 60.0)
                except (TypeError, ValueError):
                    pass
        return None

    @staticmethod
    def _backoff_delay(attempt: int, e: Exception | None = None) -> float:
        """Exponential backoff with jitter + Retry-After honoring.

        Jitter breaks the thundering herd of multiple workers retrying the
        same provider in lockstep after an outage or rate-limit event.
        """
        if e is not None:
            retry_after = LLMClient._retry_after_seconds(e)
            if retry_after is not None:
                return retry_after
        return 2**attempt + random.uniform(0, 0.5)

    # ── Public API: thin wrappers around shared core ──

    async def chat(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
    ) -> str:
        """
        Send chat completion request (async). Returns plain text.

        Gap 9.1: Delegates to _call_llm_core_async() — the shared implementation
        that consolidates retry loop, circuit breaker, rate limiting, and
        response parsing from the formerly duplicated chat()/chat_sync()/chat_async().

        Args:
            messages: List of {"role": ..., "content": ...} dicts
            temperature: Sampling temperature (default 0.3)
            max_tokens: Max tokens in response (default 500)
            response_format: Optional {"type": "json_object"} for structured output

        Returns:
            Response text string

        Raises:
            LLMUnavailableError: If client is not configured or all retries fail
        """
        result = await self._call_llm_core_async(
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format=response_format,
        )
        return result.text

    def chat_sync(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
        timeout: int | None = None,
    ) -> "LLMResponse":
        """
        Send chat completion request (synchronous).
        Used by scan-phase code that can't use async.

        Gap 9.1: Delegates to _call_llm_core_sync() — the shared implementation.

        Same parameters as chat(), plus:
        timeout: Per-request timeout in seconds. Defaults to 30.

        Returns:
            LLMResponse with .text, .input_tokens, .output_tokens, .cost_usd
        """
        return self._call_llm_core_sync(
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format=response_format,
            timeout=timeout,
        )

    async def chat_async(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 500,
        response_format: dict | None = None,
        timeout: int | None = None,
    ) -> LLMResponse:
        """
        Send chat completion request (async). Returns LLMResponse with token/cost tracking.

        Gap 9.1: Delegates to _call_llm_core_async() — the shared implementation.

        Same parameters as chat_sync, returns LLMResponse.
        Uses httpx.AsyncClient for HTTP calls.
        """
        return await self._call_llm_core_async(
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format=response_format,
            timeout=timeout,
        )

    def is_available(self) -> bool:
        """Check if the LLM client is configured and potentially reachable.

        Implements proper circuit breaker pattern (H5):
        - CLOSED: normal operation, allow calls
        - OPEN: too many failures, reject calls until cooldown expires
        - HALF-OPEN: cooldown expired, allow a single probe call.
          On success → CLOSED (failures=0). On failure → OPEN again.

        Does NOT reset _circuit_failures to 0 here — that only happens
        on actual successful API responses, ensuring proper half-open
        semantics.

        Also rejects placeholder values like "your_openai_api_key_here" or
        "change_me_" prefixed strings that are clearly not real API keys.

        Gap 9.5: When an Anthropic key (sk-ant-...) is detected but LLM_PROVIDER
        is not set, the client reports itself as unavailable with a clear error
        message logged at init time.
        """
        # The local-server transport holds no key of its own: OpenCode owns the
        # credential and makes the call, so there is nothing here to validate.
        if self._uses_opencode_server:
            with self._circuit_lock:
                if (
                    self._circuit_failures >= self._circuit_threshold
                    and time.time() < self._circuit_open_until
                ):
                    return False  # Circuit is OPEN
            return True

        if not self.api_key:
            return False
        # Reject obvious placeholder values that are not real API keys.
        # Placeholder patterns: "your_*_key_here", "change_me_*"
        _placeholder_prefixes = ("your_", "change_me_")
        if any(self.api_key.lower().startswith(p) for p in _placeholder_prefixes):
            return False
        # Gap 9.5: Anthropic key detected without provider config — unavailable
        if getattr(self, "_has_anthropic_key_without_config", False):
            return False
        # Also reject keys that are too short to be valid (most API keys are 20+ chars)
        if len(self.api_key) < 10:
            return False
        with self._circuit_lock:
            if (
                self._circuit_failures >= self._circuit_threshold
                and time.time() < self._circuit_open_until
            ):
                return False  # Circuit is OPEN
            # Cooldown expired — transition to HALF-OPEN.
            # The next call will be a probe; if it succeeds, failures
            # reset to 0. If it fails, the circuit opens again.
            # Do NOT reset _circuit_failures here (H5 fix).
        return True

    async def is_available_async(self) -> bool:
        """Async version of is_available. Same logic, awaitable."""
        return self.is_available()


def load_llm_setting(key: str, default: str = "", user_email: str | None = None) -> str:
    """
    Load an LLM feature setting from Redis.

    Settings are stored by the UI Settings page at Redis keys in the format:
    - settings:{user_email}:{key} (user-level)
    - settings:global:{key} (global default)

    When user_email is provided, the lookup is scoped to that user only.
    When not provided, only the global setting is checked — cross-tenant
    scanning of all users' settings is NOT performed (C-v5-01).

    Args:
        key: Setting key name (e.g., "llm_review_enabled", "llm_payload_generation_enabled")
        default: Default value if not found in Redis
        user_email: Optional user email for tenant-scoped lookup

    Returns:
        Setting value string, or default if not found
    """
    redis_url = os.getenv("REDIS_URL")
    if not redis_url:
        return default

    try:
        import redis as redis_module

        r = redis_module.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2)

        # Tenant-scoped lookup: check this specific user's setting first
        if user_email:
            user_key = f"settings:{user_email}:{key}"
            value = r.get(user_key)
            if value is not None:
                val = value.decode() if isinstance(value, bytes) else value
                if val:
                    logger.debug(
                        "Loaded LLM setting '%s' for user '%s' from Redis",
                        key,
                        user_email,
                    )
                    return val

        # Global fallback: check the global default setting
        global_key = f"settings:global:{key}"
        value = r.get(global_key)
        if value is not None:
            val = value.decode() if isinstance(value, bytes) else value
            if val:
                logger.debug("Loaded LLM setting '%s' from global Redis key", key)
                return val

        if not user_email:
            logger.debug(
                "No user_email provided for LLM setting '%s' — checked global default only. "
                "Pass user_email for tenant-scoped lookup (C-v5-01).",
                key,
            )

        return default

    except Exception as e:
        logger.debug("Could not load LLM setting '%s' from Redis: %s", key, e)
        return default
