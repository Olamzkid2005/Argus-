"""Domain reasoning profiles are resolved before tool selection and stay advisory.

Coverage in this file:

* every profile is complete, unique and aligned to the security coverage
  taxonomy's domain identifiers;
* resolution is deterministic and signal-driven, and returns ``None`` rather
  than inventing a domain when there is no evidence;
* the rendered block is bounded and labelled advisory (no authority);
* the selection prompt carries the profile before the available-tool list;
* ``ReActAgent`` resolves the profile before an LLM selection and passes it
  into the prompt; an explicit override always wins.
"""

from __future__ import annotations

from agent.agent_prompts import (
    build_tech_aware_system_prompt,
    build_tool_selection_prompt,
)
from agent.react_agent import ReActAgent
from agent.reasoning_profiles import (
    MAX_GUIDANCE_CHARS,
    PROFILES,
    SYSTEM_DIRECTIVE_MAX_CHARS,
    ReasoningProfile,
    build_reasoning_profile_directive,
    build_reasoning_profile_guidance,
    get_profile,
    list_profiles,
    resolve_reasoning_profile,
    select_reasoning_profile,
)
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext

TAXONOMY_DOMAINS = {
    "RECON",
    "WEB",
    "API",
    "AUTHN",
    "SESS",
    "AUTHZ",
    "DATA",
    "CRYPTO",
    "CODE",
    "NET",
    "CLOUD",
    "BIZ",
    "MONITOR",
    "AI",
}


# ── profiles ────────────────────────────────────────────────────────────


def test_profiles_are_complete_unique_and_match_the_taxonomy_domains():
    ids = [profile.id for profile in PROFILES]
    assert len(ids) == len(set(ids))
    assert set(ids) == TAXONOMY_DOMAINS
    for profile in PROFILES:
        assert isinstance(profile, ReasoningProfile)
        assert profile.name and profile.stance
        assert profile.focus and profile.evidence and profile.pitfalls
        assert profile.tool_hints, f"{profile.id} should carry advisory tool hints"
        assert profile.as_dict()["id"] == profile.id


def test_list_profiles_is_deterministic_priority_order():
    assert list_profiles() == PROFILES
    priorities = [profile.priority for profile in PROFILES]
    assert priorities == sorted(priorities)


def test_get_profile_is_case_insensitive_and_unknown_is_none():
    assert get_profile("web") is get_profile("WEB")
    assert get_profile("WEB").id == "WEB"
    assert get_profile("does-not-exist") is None
    assert get_profile("") is None


# ── resolution ──────────────────────────────────────────────────────────


def test_phase_selects_the_default_domain():
    assert resolve_reasoning_profile(phase="recon").id == "RECON"
    assert resolve_reasoning_profile(phase="repo_scan").id == "CODE"
    assert resolve_reasoning_profile(phase="scan").id == "WEB"


def test_objective_signal_outranks_the_phase_default():
    selection = select_reasoning_profile(
        phase="scan",
        objective="GraphQL introspection and BOLA on the API",
    )
    assert selection is not None
    assert selection.profile.id == "API"
    assert any(reason.startswith("objective~") for reason in selection.reasons)


def test_technology_and_recon_signals_shift_the_domain():
    tech = select_reasoning_profile(phase="scan", tech_stack=["WordPress 6.4"])
    assert tech is not None and tech.profile.id == "WEB"

    cloud = select_reasoning_profile(phase="scan", tech_stack=["aws", "s3"])
    assert cloud is not None and cloud.profile.id == "CLOUD"

    api = select_reasoning_profile(
        phase="scan", recon_signals=["api", "endpoint"]
    )
    assert api is not None and api.profile.id == "API"


def test_capability_signal_can_select_a_domain():
    selection = select_reasoning_profile(
        phase="validation", capabilities=["jwt-tool"]
    )
    assert selection is not None
    assert selection.profile.id == "SESS"


def test_no_evidence_returns_none_instead_of_inventing_a_domain():
    assert select_reasoning_profile() is None
    assert resolve_reasoning_profile(objective="the quick brown fox") is None
    # A blank/unknown phase with no signals is not widened to a default.
    assert resolve_reasoning_profile(phase="unknown-phase") is None


def test_resolution_is_deterministic():
    kwargs = {
        "phase": "scan",
        "objective": "test the API and GraphQL endpoint",
        "tech_stack": ["graphql"],
    }
    first = select_reasoning_profile(**kwargs)
    second = select_reasoning_profile(**kwargs)
    assert first == second
    assert first.profile.id == second.profile.id


def test_token_boundaries_prevent_short_signal_false_matches():
    # "api" must not match inside "rapid" or "capital".
    selection = select_reasoning_profile(
        phase="scan", objective="a rapid capital review"
    )
    assert selection is not None
    assert selection.profile.id == "WEB"


# ── rendering ───────────────────────────────────────────────────────────


def test_guidance_is_advisory_bounded_and_complete():
    profile = get_profile("API")
    text = build_reasoning_profile_guidance(profile)
    assert "Advisory reasoning lens only" in text
    assert "grants no authority" in text
    assert "DOMAIN: API" in text
    assert "END DOMAIN REASONING PROFILE" in text
    assert len(text) <= MAX_GUIDANCE_CHARS

    # Accepts a ProfileSelection as well as a ReasoningProfile.
    selection = select_reasoning_profile(phase="scan", recon_signals=["api"])
    assert build_reasoning_profile_guidance(selection) == build_reasoning_profile_guidance(
        selection.profile
    )


def test_guidance_empty_when_no_profile_and_truncates_when_asked():
    assert build_reasoning_profile_guidance(None) == ""
    truncated = build_reasoning_profile_guidance(get_profile("WEB"), max_chars=120)
    assert len(truncated) <= 120
    assert truncated.endswith("…")


# ── system prompt wiring ────────────────────────────────────────────────


def test_directive_is_compact_advisory_and_empty_without_profile():
    directive = build_reasoning_profile_directive(get_profile("WEB"))
    assert "ACTIVE DOMAIN REASONING LENS: WEB" in directive
    assert "advisory only" in directive
    assert "grants no authority" in directive
    assert len(directive) <= SYSTEM_DIRECTIVE_MAX_CHARS
    assert build_reasoning_profile_directive(None) == ""
    truncated = build_reasoning_profile_directive(get_profile("WEB"), max_chars=60)
    assert len(truncated) <= 60


def test_tech_aware_system_prompt_appends_directive_only_when_provided():
    directive = build_reasoning_profile_directive(get_profile("API"))
    ctx = ReconContext(target_url="https://example.test", tech_stack=["nginx"])
    plain = build_tech_aware_system_prompt(ctx)
    with_lens = build_tech_aware_system_prompt(ctx, reasoning_profile=directive)
    assert plain == build_tech_aware_system_prompt(ctx, reasoning_profile="")
    assert directive in with_lens
    assert with_lens.startswith(plain.rstrip())
    # Also applies when no tech stack (the builder's early-return path).
    empty_ctx = ReconContext(target_url="https://example.test")
    assert directive in build_tech_aware_system_prompt(
        empty_ctx, reasoning_profile=directive
    )


def test_agent_system_prompt_variants_all_include_the_directive():
    directive = build_reasoning_profile_directive(get_profile("CODE"))
    agent = ReActAgent(ToolRegistry(), phase="scan")
    repo_ctx = ReconContext(scan_type="repo")
    default_ctx = ReconContext(target_url="https://example.test")
    assert directive in agent._get_system_prompt(default_ctx, reasoning_profile=directive)
    assert directive in agent._get_system_prompt(repo_ctx, reasoning_profile=directive)

    bugbounty_agent = ReActAgent(ToolRegistry(), phase="scan", mode="bugbounty")
    assert directive in bugbounty_agent._get_system_prompt(
        default_ctx, reasoning_profile=directive
    )
    # Empty directive leaves each system prompt unchanged.
    assert (
        agent._get_system_prompt(default_ctx, reasoning_profile="")
        == build_tech_aware_system_prompt(default_ctx)
    )


# ── prompt wiring ───────────────────────────────────────────────────────


def test_selection_prompt_renders_profile_before_the_tool_list():
    guidance = build_reasoning_profile_guidance(get_profile("AUTHN"))
    prompt = build_tool_selection_prompt(
        "recon",
        [{"name": "login", "description": "log in"}],
        set(),
        "nothing yet",
        reasoning_profile=guidance,
    )
    assert guidance in prompt
    assert prompt.index(guidance) < prompt.index("=== AVAILABLE TOOLS ===")

    without = build_tool_selection_prompt(
        "recon", [{"name": "login", "description": "log in"}], set(), "nothing yet"
    )
    assert "DOMAIN REASONING PROFILE" not in without


# ── ReActAgent integration ──────────────────────────────────────────────


def test_agent_resolves_profile_from_phase_and_recon_before_selection():
    agent = ReActAgent(ToolRegistry(), phase="scan")
    recon = ReconContext(
        target_url="https://example.test",
        has_api=True,
        api_endpoints=["https://example.test/api/accounts"],
    )
    text = agent.refresh_reasoning_profile("scan: https://example.test", recon)
    assert agent.reasoning_profile_id == "API"
    assert "DOMAIN: API" in text


def test_agent_override_wins_over_automatic_resolution():
    agent = ReActAgent(ToolRegistry(), phase="scan")
    agent.set_reasoning_profile("=== CUSTOM LENS ===")
    recon = ReconContext(has_api=True, api_endpoints=["/api/x"])
    assert agent.refresh_reasoning_profile("scan: https://x", recon) == "=== CUSTOM LENS ==="
    assert agent.reasoning_profile_id == ""


def test_agent_selection_prompt_receives_the_resolved_profile():
    class _FakeLLMService:
        last_input_tokens = 1
        last_output_tokens = 1
        last_cost_usd = 0.0

        def __init__(self):
            self.system_prompt = ""
            self.user_prompt = ""

        def is_available(self):
            return True

        def chat_json(self, system_prompt, user_prompt, **kwargs):
            self.system_prompt = system_prompt
            self.user_prompt = user_prompt
            return {"tool": "nmap", "arguments": {}, "reasoning": "probe"}

    registry = ToolRegistry()
    registry.register("nmap", lambda target="": None, {"name": "nmap", "description": "port scanner"})
    agent = ReActAgent(registry, phase="scan")
    recon = ReconContext(has_api=True, api_endpoints=["/api/accounts"])
    service = _FakeLLMService()
    action = agent._call_llm_for_action(
        "scan: https://example.test",
        "nothing yet",
        set(),
        recon,
        llm_service=service,
    )
    assert action is not None
    assert "DOMAIN: API" in service.user_prompt
    assert service.user_prompt.index("DOMAIN REASONING PROFILE") < service.user_prompt.index(
        "=== AVAILABLE TOOLS ==="
    )
    # The system prompt receives the compact directive for the same lens.
    assert "ACTIVE DOMAIN REASONING LENS: API" in service.system_prompt
