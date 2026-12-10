"""Execution backends for AEE.

The first backend runs a generated script as a restricted subprocess. That is
weaker than a container: the child runs as the same operating-system user as
the worker, so it can read anything that user can read. The capability report
states exactly which protections are enforced and which are unavailable, and
callers must refuse tasks whose required isolation is not met.

Enforced here: a dedicated process group, an explicit environment allowlist
(no inherited credentials), a controlled working directory, argv-only spawning
(no shell), a wall-clock timeout, bounded output capture, and POSIX resource
limits where the platform supports them.

Not provided: filesystem confinement, a distinct user, kernel-level syscall
filtering. A network namespace is used only when the host can actually create
one (`unshare -rn`); otherwise the report says network isolation is
unavailable rather than implying it.
"""

from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .contracts import (
    EnvironmentSession,
    ExecutionProfile,
    NetworkPolicy,
    ScriptRequest,
)
from .target_egress import (
    TargetEgressBroker,
    bootstrap_command,
    confinement_command,
    confinement_kind,
    reset_confinement_cache,
)

try:  # POSIX only; the backend reports the limitation elsewhere.
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

_READ_CHUNK = 16384
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"


def _egress_report_summary() -> dict[str, Any]:
    """Path-to-status map from the capability report, or a safe empty map."""
    try:
        from runtime.egress_report import build_egress_report

        return build_egress_report().summary()
    except Exception:  # noqa: BLE001 - reporting must never break execution
        return {}


@dataclass
class BackendCapabilities:
    """What a backend actually enforces on this host."""

    backend_type: str
    enforced: tuple[str, ...] = ()
    best_effort: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend_type": self.backend_type,
            "enforced": list(self.enforced),
            "best_effort": list(self.best_effort),
            "unavailable": list(self.unavailable),
            "details": dict(self.details),
        }


@dataclass
class BackendOutcome:
    """Raw outcome from a backend, before AEE attaches script provenance."""

    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    timed_out: bool = False
    refused: bool = False
    errors: list[str] = field(default_factory=list)
    resource_usage: dict[str, Any] = field(default_factory=dict)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    isolation: dict[str, Any] = field(default_factory=dict)
    #: Broker verdicts for this execution, in the order they happened. They are
    #: attached to the existing continuity journal by the manager; they are not
    #: a second event store.
    egress_decisions: list[dict[str, Any]] = field(default_factory=list)


class ExecutionBackend(ABC):
    """The interface future backends implement without touching ReAct."""

    backend_type = "abstract"

    @abstractmethod
    def execute(
        self,
        session: EnvironmentSession,
        script: ScriptRequest,
        *,
        timeout_seconds: int,
        output_limit_bytes: int,
        egress_authorizer: Any | None = None,
        egress_decision_sink: Any | None = None,
    ) -> BackendOutcome:
        """Run one script for one session."""

    @abstractmethod
    def terminate(self, session: EnvironmentSession) -> dict[str, Any]:
        """Terminate the session's processes and report what happened."""

    @abstractmethod
    def inspect(self, session: EnvironmentSession) -> dict[str, Any]:
        """Report active processes and backend state for a session."""

    @abstractmethod
    def capabilities(self) -> BackendCapabilities:
        """Report enforced and unavailable protections."""


class RestrictedSubprocessBackend(ExecutionBackend):
    """Run a script as a restricted child process on the worker host."""

    backend_type = "restricted_subprocess"

    def __init__(
        self,
        *,
        process_registry: Any | None = None,
        network_isolation_probe: Any | None = None,
        egress_confinement_probe: Any | None = None,
    ) -> None:
        self._registry = process_registry
        self._network_probe = network_isolation_probe
        self._network_available: bool | None = None
        #: Tests inject a probe so they do not depend on the host's sandbox /
        #: seccomp support. ``None`` asks the real host.
        self._egress_probe = egress_confinement_probe
        self._egress_kind: str | None = None

    # ----- capabilities -----

    def _registry_or_default(self) -> Any:
        if self._registry is not None:
            return self._registry
        from tools.process_ownership import get_process_registry

        return get_process_registry()

    def _network_isolation_available(self) -> bool:
        if self._network_available is None:
            if self._network_probe is not None:
                self._network_available = bool(self._network_probe())
            elif os.environ.get("AEE_ENABLE_NETWORK_NAMESPACE", "1") != "1":
                self._network_available = False
            elif platform.system() != "Linux" or shutil.which("unshare") is None:
                self._network_available = False
            else:
                try:
                    probe = subprocess.run(  # noqa: S603 - fixed argv, no shell
                        ["unshare", "-rn", "--", "true"],
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
                    self._network_available = probe.returncode == 0
                except (OSError, subprocess.SubprocessError):
                    self._network_available = False
        return self._network_available

    def _egress_confinement(self) -> str:
        """Which host mechanism confines child egress, or ``""``.

        The answer is a capability, not a claim: when this is empty no profile
        may require enforced target-only egress, and profiles that only require
        static validation run as they did before. It is cached for the process
        because probing forks a child.
        """
        if self._egress_kind is None:
            if self._egress_probe is not None:
                try:
                    self._egress_kind = str(self._egress_probe() or "")
                except Exception:  # noqa: BLE001 - an unavailable probe is unavailable
                    self._egress_kind = ""
            else:
                self._egress_kind = confinement_kind()
        return self._egress_kind

    def reset_egress_probe(self) -> None:
        """Forget the cached confinement probe (tests or a host change)."""
        self._egress_kind = None
        if self._egress_probe is None:
            reset_confinement_cache()

    def capabilities(self) -> BackendCapabilities:
        enforced = [
            "process_group",
            "environment_allowlist",
            "working_directory",
            "no_shell",
            "timeout",
            "output_limit",
        ]
        unavailable = [
            "filesystem_isolation",
            "distinct_user",
            # RLIMIT_NPROC counts every process of the OS user, so it cannot
            # cap one task's process tree without breaking unrelated work.
            "process_tree_limit",
        ]
        egress_kind = self._egress_confinement()
        if egress_kind:
            # The child has no usable socket API and every connection goes
            # through the broker, which asks the existing scope/policy decision.
            enforced.append("target_only_network")
            enforced.append("syscall_filtering")
        else:
            # Static destination validation is not a network boundary; say so
            # rather than implying the child is confined.
            unavailable.append("network_isolation")
            unavailable.append("target_only_network")
            unavailable.append("syscall_filtering")
        best_effort = ["posix_rlimits"] if resource is not None else []
        if resource is None:
            unavailable.append("resource_limits")

        network = self._network_isolation_available()
        if network:
            enforced.append("network_namespace")
        elif "network_isolation" not in unavailable:
            unavailable.append("network_isolation")

        return BackendCapabilities(
            backend_type=self.backend_type,
            enforced=tuple(enforced),
            best_effort=tuple(best_effort),
            unavailable=tuple(unavailable),
            details={
                "platform": platform.system(),
                "python": sys.version.split()[0],
                "network_isolation": network,
                "no_network_enforcement": (
                    "network_namespace" if network else (egress_kind or "unavailable")
                ),
                "target_only_network_enforced": bool(egress_kind),
                "egress_enforcement": egress_kind or "unavailable",
                "egress_static_validation": True,
                "network_note": (
                    "static URL validation is always applied; enforced target-only "
                    "egress additionally requires a host confinement mechanism "
                    "(sandbox-exec on macOS, seccomp on Linux)"
                    if egress_kind
                    else "a network namespace is used only when the host can create "
                    "one; there is no mechanism that confines egress to a set of "
                    "authorized targets, and no target-only enforcement is claimed"
                ),
                "filesystem_note": (
                    "the child runs with the worker's OS user; cwd is not "
                    "filesystem isolation"
                ),
                "rlimit_note": (
                    "POSIX limits are applied before exec where the platform "
                    "supports them; the child cannot report a refused limit"
                ),
                # Every network path's honest status (ENFORCED / PARTIAL /
                # STATIC_ONLY / UNSUPPORTED / FAILED), so a caller can never
                # confuse argument validation with a network boundary.
                "egress_report": _egress_report_summary(),
            },
        )

    # ----- execution -----

    def _resolve_interpreter(self, profile: ExecutionProfile) -> str | None:
        if profile.runtime != "python3":
            return None
        if "python3" not in profile.approved_executables:
            return None
        candidate = sys.executable
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        return shutil.which("python3")

    def _build_env(
        self,
        profile: ExecutionProfile,
        workspace: Path,
        overrides: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Fresh environment: nothing is inherited unless the profile names it.

        Agent-supplied values are accepted only for names the profile allows;
        anything else is ignored rather than becoming an accidental channel for
        host credentials.
        """
        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", _DEFAULT_PATH),
            "HOME": str(workspace / "home"),
            "TMPDIR": str(workspace / "tmp"),
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for name in profile.env_allowlist:
            value = os.environ.get(name)
            if value is not None:
                env[name] = value
        for name, value in (overrides or {}).items():
            if name in profile.env_allowlist:
                env[name] = value
        env.setdefault("LANG", "C.UTF-8")
        return env

    @staticmethod
    def _rlimit_setter(profile: ExecutionProfile) -> Any:
        if resource is None:
            return None

        def _apply() -> None:
            def set_limit(kind: int, soft: int, hard: int | None = None) -> None:
                try:
                    resource.setrlimit(kind, (soft, hard if hard is not None else soft))
                except (ValueError, OSError):
                    pass

            cpu = max(1, int(profile.cpu_seconds))
            set_limit(resource.RLIMIT_CPU, cpu, cpu + 1)
            if profile.memory_limit_mb > 0:
                limit = int(profile.memory_limit_mb) * 1024 * 1024
                set_limit(resource.RLIMIT_AS, limit)
            # Deliberately no RLIMIT_NPROC: it is a per-user limit on Linux
            # and macOS, not a per-task process-tree cap, and a small value
            # makes every fork in the child fail.
            set_limit(resource.RLIMIT_FSIZE, max(profile.output_limit_bytes * 4, 16 * 1024 * 1024))
            set_limit(resource.RLIMIT_NOFILE, 256)

        return _apply

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass

    def execute(
        self,
        session: EnvironmentSession,
        script: ScriptRequest,
        *,
        timeout_seconds: int,
        output_limit_bytes: int,
        egress_authorizer: Any | None = None,
        egress_decision_sink: Any | None = None,
    ) -> BackendOutcome:
        profile = session.profile
        started = time.monotonic()
        network_enforced = self._network_isolation_available()
        egress_kind = self._egress_confinement()
        target_network_enforced = bool(
            egress_kind and profile.network_policy is not NetworkPolicy.NONE
        )
        isolation = {
            "backend": self.backend_type,
            "network_isolation_enforced": network_enforced,
            "target_only_network_enforced": target_network_enforced,
            "egress_enforcement": egress_kind or "unavailable",
            "filesystem_isolation_enforced": False,
            "same_os_user": True,
            "network_policy": profile.network_policy.value,
            # What was actually achieved for this run, stated plainly:
            #  - "no_network" is only true when the namespace could be created;
            #  - "target_only_static" means literal URLs were validated before
            #    dispatch (the manager does that) and the process was not
            #    confined to them;
            #  - "target_only" is never true here: this backend cannot confine
            #    egress, and such a profile is refused above.
            "no_network_enforced": (
                network_enforced
                if profile.network_policy is NetworkPolicy.NONE
                else False
            ),
            "target_only_static_validation": (
                profile.network_policy is NetworkPolicy.TARGET_ONLY_STATIC
            ),
        }

        if (
            profile.network_policy is NetworkPolicy.TARGET_ONLY
            and not target_network_enforced
        ):
            # A profile that declares enforced target-only egress must not run
            # where that cannot be enforced. The manager refuses this earlier;
            # this keeps a hand-built profile from slipping through.
            return BackendOutcome(
                refused=True,
                errors=[
                    "profile requires enforced target-only network access, which "
                    f"{self.backend_type} cannot provide"
                ],
                isolation=isolation,
            )

        if script.runtime not in profile.approved_executables:
            return BackendOutcome(
                refused=True,
                errors=[
                    f"runtime {script.runtime!r} is not approved by profile "
                    f"{profile.profile_id!r}"
                ],
                isolation=isolation,
            )
        interpreter = self._resolve_interpreter(profile)
        if interpreter is None:
            return BackendOutcome(
                refused=True,
                errors=[f"runtime {profile.runtime!r} is not available on this worker"],
                isolation=isolation,
            )

        try:
            workspace = Path(session.workspace_path).resolve(strict=True)
        except OSError as exc:
            return BackendOutcome(
                refused=True,
                errors=[f"workspace is unavailable: {exc}"],
                isolation=isolation,
            )
        if not workspace.is_dir():
            return BackendOutcome(
                refused=True,
                errors=[f"workspace is not a directory: {workspace}"],
                isolation=isolation,
            )
        script_path = (workspace / script.filename).resolve()
        if not script_path.is_relative_to(workspace) or not script_path.is_file():
            return BackendOutcome(
                refused=True,
                errors=[f"script path is not inside the workspace: {script.filename!r}"],
                isolation=isolation,
            )

        command = [interpreter, "-I", "-B", str(script_path)]
        if profile.network_policy is NetworkPolicy.NONE and self._network_isolation_available():
            command = ["unshare", "-rn", "--", *command]

        env = self._build_env(profile, workspace, script.environment)
        # Only names are recorded; values never enter the execution metadata.
        isolation["environment_keys"] = sorted(env)

        broker: TargetEgressBroker | None = None
        confinement_preexec = None
        pass_fds: tuple[int, ...] = ()
        if profile.network_policy in (
            NetworkPolicy.TARGET_ONLY_STATIC,
            NetworkPolicy.TARGET_ONLY,
        ) and egress_kind:
            if egress_authorizer is None:
                # The mechanism exists but this caller did not supply the
                # engagement decision. Running without it would be an
                # unauthorized network path, so refuse instead.
                return BackendOutcome(
                    refused=True,
                    errors=[
                        "target-only egress enforcement is available but no "
                        "authorization decision was supplied; refusing to run"
                    ],
                    isolation=isolation,
                )
            try:
                revalidate_seconds = float(
                    os.environ.get("AEE_EGRESS_REVALIDATE_SECONDS", "5")
                )
            except (TypeError, ValueError):
                revalidate_seconds = 5.0
            # A live tunnel must not be able to opt out of revalidation through
            # configuration: zero, negative or non-finite values keep the
            # default, and the interval has a sane floor.
            if not revalidate_seconds > 0 or revalidate_seconds > 3600:
                revalidate_seconds = 5.0
            revalidate_seconds = max(1.0, revalidate_seconds)
            broker = TargetEgressBroker(
                egress_authorizer,
                on_decision=egress_decision_sink,
                # A live tunnel is rechecked against current authorization, not
                # the decision that was current when it opened.
                revalidate=egress_authorizer,
                revalidate_interval=revalidate_seconds,
            )
            try:
                pass_fds = tuple(broker.start()) + (broker.control_fd(),)
                command = bootstrap_command(
                    interpreter, script_path, pass_fds[:-1], broker.control_fd()
                )
                command, confinement_preexec = confinement_command(
                    command, workspace, kind=egress_kind
                )
            except (OSError, RuntimeError, ValueError) as exc:
                broker.close()
                return BackendOutcome(
                    refused=True,
                    errors=[
                        "target-only egress enforcement could not start, refusing "
                        f"to run the script: {exc}"
                    ],
                    isolation=isolation,
                )
            isolation["egress_channel_count"] = len(pass_fds) - 1
            isolation["egress_broker"] = "inherited_channels"
            isolation["egress_child_sockets"] = False
        elif profile.network_policy is NetworkPolicy.NONE and egress_kind:
            # ``NONE`` is a promise too. Confine it with the same host mechanism
            # instead of relying on a namespace that macOS cannot create.
            try:
                command, confinement_preexec = confinement_command(
                    command, workspace, kind=egress_kind
                )
                isolation["no_network_enforced"] = True
            except (OSError, ValueError) as exc:
                return BackendOutcome(
                    refused=True,
                    errors=[
                        "no-network enforcement could not start, refusing to run "
                        f"the script: {exc}"
                    ],
                    isolation=isolation,
                )

        rlimit_preexec = self._rlimit_setter(profile)
        if confinement_preexec is not None:
            def preexec() -> None:
                if rlimit_preexec is not None:
                    rlimit_preexec()
                confinement_preexec()
        else:
            preexec = rlimit_preexec

        timeout = max(1, min(int(timeout_seconds), profile.timeout_limit))
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, fixed interpreter
                command,
                cwd=str(workspace),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                close_fds=True,
                pass_fds=pass_fds,
                preexec_fn=preexec,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if broker is not None:
                broker.close()
            return BackendOutcome(
                refused=True,
                errors=[f"could not start execution: {exc}"],
                isolation=isolation,
            )
        if broker is not None:
            broker.release_child_ends()

        registry = self._registry_or_default()
        owner = (session.engagement_id, session.task_id, session.session_id)
        try:
            registry.register_task(*owner, proc)
        except Exception:  # noqa: BLE001 - recorded, cleanup still runs
            session.process_group_id = proc.pid

        buffers: dict[str, list[str]] = {"stdout": [], "stderr": []}
        sizes: dict[str, int] = {"stdout": 0, "stderr": 0}
        truncated: dict[str, bool] = {"stdout": False, "stderr": False}

        def pump(name: str) -> None:
            stream = getattr(proc, name)
            if stream is None:
                return
            while True:
                chunk = stream.read(_READ_CHUNK)
                if not chunk:
                    return
                if sizes[name] < output_limit_bytes:
                    remaining = output_limit_bytes - sizes[name]
                    buffers[name].append(chunk[:remaining])
                sizes[name] += len(chunk)
                if sizes[name] > output_limit_bytes:
                    truncated[name] = True

        readers = [
            threading.Thread(target=pump, args=(name,), daemon=True)
            for name in ("stdout", "stderr")
        ]
        for reader in readers:
            reader.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        finally:
            for reader in readers:
                reader.join(timeout=5)
            try:
                registry.unregister_task(*owner, proc)
            except Exception:  # noqa: BLE001 - teardown must not mask the result
                pass

        egress_decisions: list[dict[str, Any]] = []
        if broker is not None:
            egress_decisions = [item.to_dict() for item in broker.decisions]
            isolation["egress_decisions"] = len(egress_decisions)
            isolation["egress_allowed"] = sum(
                1 for item in egress_decisions if item.get("decision") == "allow"
            )
            isolation["egress_denied"] = sum(
                1 for item in egress_decisions if item.get("decision") == "deny"
            )
            isolation["egress_decisions_recorded"] = (
                egress_decision_sink is not None and broker.audit_failures == 0
            )
            isolation["egress_decision_sink"] = egress_decision_sink is not None
            if broker.audit_failures:
                # The broker refused the affected connection; say so rather
                # than reporting a clean run whose audit trail has holes.
                isolation["egress_audit_failures"] = broker.audit_failures
            broker.close()

        duration_ms = int((time.monotonic() - started) * 1000)
        session.process_group_id = proc.pid
        stdout = "".join(buffers["stdout"])
        stderr = "".join(buffers["stderr"])
        resource_usage = {
            "wall_ms": duration_ms,
            "stdout_bytes": sizes["stdout"],
            "stderr_bytes": sizes["stderr"],
            "output_limit_bytes": output_limit_bytes,
            "timeout_seconds": timeout,
            "pid": proc.pid,
        }
        return BackendOutcome(
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=timed_out,
            errors=[] if not timed_out else [f"execution exceeded {timeout}s"],
            resource_usage=resource_usage,
            stdout_truncated=truncated["stdout"],
            stderr_truncated=truncated["stderr"],
            isolation=isolation,
            egress_decisions=egress_decisions,
        )

    # ----- ownership / inspection -----

    def terminate(self, session: EnvironmentSession) -> dict[str, Any]:
        report = self._registry_or_default().terminate_task(
            session.engagement_id,
            session.task_id,
            session.session_id,
            grace_seconds=2.0,
        )
        return {
            "engagement_id": session.engagement_id,
            "task_id": session.task_id,
            "session_id": session.session_id,
            "terminated": list(getattr(report, "terminated", [])),
            "escalated": list(getattr(report, "escalated", [])),
            "errors": list(getattr(report, "errors", [])),
            "ok": bool(getattr(report, "ok", False)),
        }

    def inspect(self, session: EnvironmentSession) -> dict[str, Any]:
        active = self._registry_or_default().active_for_task(
            session.engagement_id, session.task_id, session.session_id
        )
        return {
            "session_id": session.session_id,
            "state": session.state.value,
            "backend_type": self.backend_type,
            "workspace": session.workspace_path,
            "workspace_exists": Path(session.workspace_path).is_dir(),
            "active_pids": list(active),
            "capabilities": self.capabilities().to_dict(),
        }
