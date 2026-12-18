"""Six agentic failure modes and the Argus controls that address them (Phase 9).

The six modes are the S11 taxonomy: memory, hallucinations, tool use, anchoring,
automation bias and loops. Each control below names the existing service that
does the work and an honest support level:

* ``supported`` — the control is on a production path and has tests;
* ``partial`` — the control exists but one part of the mode is not covered;
* ``unsupported`` — no reliable control exists; the limitation is stated.

This report is descriptive. It is not a security-coverage dimension, does not
produce a composite score, and cannot authorize a tool.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "FAILURE_MODES",
    "FailureMode",
    "FailureModeControl",
    "build_failure_mode_report",
]


@dataclass(frozen=True)
class FailureModeControl:
    name: str
    location: str
    support: str
    evidence: str = ""

    def __post_init__(self) -> None:
        if self.support not in {"supported", "partial", "unsupported"}:
            raise ValueError(f"unknown support level {self.support!r}")


@dataclass(frozen=True)
class FailureMode:
    mode_id: str
    label: str
    question: str
    controls: tuple[FailureModeControl, ...]
    limitation: str = ""

    @property
    def support(self) -> str:
        """Strongest honest aggregate, never a score.

        A mode is ``supported`` only when every named control is supported. One
        partial control makes the mode partial; an unsupported control makes it
        unsupported because the report must not imply a control that is absent.
        """
        states = {control.support for control in self.controls}
        if "unsupported" in states:
            return "unsupported"
        if "partial" in states or not states:
            return "partial"
        return "supported"

    def to_dict(self) -> dict:
        return {
            "mode_id": self.mode_id,
            "label": self.label,
            "question": self.question,
            "aggregate_support": self.support,
            "controls": [
                {
                    "name": control.name,
                    "location": control.location,
                    "support": control.support,
                    "evidence": control.evidence,
                }
                for control in self.controls
            ],
            "limitation": self.limitation,
        }


FAILURE_MODES: tuple[FailureMode, ...] = (
    FailureMode(
        mode_id="memory",
        label="Memory",
        question="Does state survive, and is it still valid when it returns?",
        controls=(
            FailureModeControl(
                "Evidence-gated continuity and invalidation",
                "agent/continuity_session.py::recover, agent/memory_invalidation.py",
                "supported",
                "usable_memory is rendered only after a completed invalidation pass",
            ),
            FailureModeControl(
                "Snapshot/journal integrity check",
                "agent/continuity_compactor.py::verify_snapshot",
                "supported",
                "a snapshot is compared with a full replay at its boundary",
            ),
            FailureModeControl(
                "Independent cold read",
                "agent/memory_cold_reader.py::ColdReader",
                "partial",
                "implemented and tested, not yet a required recovery step",
            ),
        ),
    ),
    FailureMode(
        mode_id="hallucinations",
        label="Hallucinations",
        question="Is a claim backed by evidence, or only by model output?",
        controls=(
            FailureModeControl(
                "Verification contracts and proof vocabulary",
                "contracts/verification_contracts.json, database/verification_provenance.py",
                "supported",
                "a proof status requires a named verifier and captured evidence",
            ),
            FailureModeControl(
                "Failure-to-pass remediation gate",
                "runtime/fix_gate.py, runtime/fix_gate_store.py",
                "supported",
                "fixed requires a new post-claim observation, not a status edit",
            ),
            FailureModeControl(
                "Coverage four-dimensional separation",
                "security_coverage/engine.py",
                "supported",
                "verified is separate from executed and evidence",
            ),
        ),
    ),
    FailureMode(
        mode_id="tool_use",
        label="Tool use",
        question="Can the harness actually drive the tools it claims?",
        controls=(
            FailureModeControl(
                "Declared registry and availability",
                "tool_definitions.py, mcp_server.py::get_tools",
                "supported",
                "disabled/unavailable tools are marked, never advertised as executable",
            ),
            FailureModeControl(
                "Execution boundary and scope",
                "tools/tool_runner.py, aee/manager.py, tools/effective_scope.py",
                "supported",
                "every dispatch applies the deterministic scope and policy gate",
            ),
            FailureModeControl(
                "Tool result verification",
                "tests/test_generated_tool_verification.py",
                "partial",
                "live execution depends on the runner's installed tool set",
            ),
        ),
    ),
    FailureMode(
        mode_id="anchoring",
        label="Anchoring",
        question="Does the harness fixate on the first hypothesis?",
        controls=(
            FailureModeControl(
                "Breadth-first exploration and coverage gaps",
                "orchestrator_pkg/planning/exploration_planner.py",
                "partial",
                "asset classes are interleaved; hypothesis ranking remains advisory",
            ),
            FailureModeControl(
                "Duplicate-work gate",
                "runtime/pre_gate.py::DuplicateWorkGate",
                "partial",
                "wired into adaptive planning; not every planner path consumes it",
            ),
            FailureModeControl(
                "Rejected-hypothesis memory",
                "agent/continuity_memory.py",
                "supported",
                "rejected hypotheses are retained so they are not silently retried",
            ),
        ),
    ),
    FailureMode(
        mode_id="automation_bias",
        label="Automation bias",
        question="Does the harness accept its own output without independent corroboration?",
        controls=(
            FailureModeControl(
                "Post-claim re-execution gate",
                "runtime/fix_gate.py::evaluate",
                "supported",
                "a claim is unproven unless a new observation supports it",
            ),
            FailureModeControl(
                "Independent verifier provenance",
                "database/verification_provenance.py",
                "supported",
                "the verifier that captured the evidence must be the recorded one",
            ),
            FailureModeControl(
                "Browser proof ingestion",
                "Argus-Tui browser verifier -> MCP verification_record -> verification_results",
                "supported",
                "browser proofs are validated against the shared contract and persisted "
                "in the Python verification ledger",
            ),
        ),
    ),
    FailureMode(
        mode_id="loops",
        label="Loops",
        question="Does the harness stop when it should?",
        controls=(
            FailureModeControl(
                "Loop and cost budgets",
                "loop_budget_manager.py, config/constants.py",
                "supported",
                "iteration and cost caps stop a run",
            ),
            FailureModeControl(
                "Context reserve",
                "runtime/context_budget.py, ReactAgent.get_context",
                "supported",
                "a 25% reserve is held back and the prompt is trimmed",
            ),
            FailureModeControl(
                "Low-signal stop",
                "runtime/governance.py",
                "supported",
                "zero-finding and low-signal stops have named reasons",
            ),
        ),
    ),
)


def build_failure_mode_report() -> dict:
    """Return the deterministic six-mode report."""
    modes = [mode.to_dict() for mode in FAILURE_MODES]
    return {
        "schema_version": 1,
        "note": (
            "Failure-mode support is descriptive and separate from the coverage "
            "dimensions; it is not a score and does not authorize execution."
        ),
        "modes": modes,
        "counts": {
            "supported": sum(1 for mode in modes if mode["aggregate_support"] == "supported"),
            "partial": sum(1 for mode in modes if mode["aggregate_support"] == "partial"),
            "unsupported": sum(
                1 for mode in modes if mode["aggregate_support"] == "unsupported"
            ),
        },
    }
