"""The main API. Wrap every action your agent takes in `recorder.run(...)`."""
import atexit
import hashlib
import os
import time
import warnings
from functools import wraps
from pathlib import Path
from threading import Condition, get_ident
from typing import Any, Callable
from weakref import WeakKeyDictionary

from . import _recorder_signals
from .contract import ContractVerdict, TaskContract
from .executor import error_signature, fingerprint, run_command
from .isolation import IsolationRefused, ProductionProfile
from .keys import KeyRef, SigningKeyProvider, _load_signing_keys
from .loop_detector import LoopConfig, LoopDetector
from .approval import ApprovalHandler, ApprovalRequest, _RecorderCallback
from .policy import PolicyAction, SecurityPolicy
from .privacy import minimal_data
from .redact import Redactor, merge_counts
from .semantic_detector import SemanticDriftConfig, SemanticDriftDetector
from .signer import (
    DEFAULT_ED25519_KEY_PATH, ChainWriter, load_or_create_key, load_ed25519_private_key,
    manifest_path, receipt_path,
)
from .toolcall import MAX_PAYLOAD_BYTES, as_text, cap_payload, serialize, to_jsonable
from .linux_backend import LocalLinuxSandbox
from .workspace import workspace_hash


def _crash_kind(sbx: dict):
    if sbx.get("linux_stop"):
        return sbx["linux_stop"]
    if sbx.get("oom_events", 0) > 0 or sbx.get("oom_killed"):
        return "oom_kill"
    if sbx.get("running") is False:
        return "container_stopped"
    return None


def _make_stream_record(
    text: str,
    total_bytes: int | None = None,
    truncated: bool = False,
) -> dict:
    encoded = text.encode("utf-8")
    tb = len(encoded) if total_bytes is None else total_bytes

    return {
        "text": text,
        "total_chars": tb,
        "total_bytes": tb,
        "truncated": truncated,
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


class RecorderClosedError(RuntimeError):
    """The session has stopped accepting actions."""


def _note_close_failure(error: BaseException, stages: tuple[str, ...]) -> None:
    """Keep the primary exception and report only stage names for later failures."""
    message = "Recorder finalization failed during " + ", ".join(stages)
    if hasattr(error, "add_note"):
        error.add_note(message)
    elif error.__cause__ is None:  # Python 3.10
        error.__cause__ = RuntimeError(message)


def _recording(method):
    """Serialize operations without holding a mutex through user code or I/O."""
    @wraps(method)
    def guarded(self, *args, **kwargs):
        with self._condition:
            if self._owner == get_ident() and not self.closed:
                raise RuntimeError("Cannot nest recorder operations")
            self._condition.wait_for(lambda: self.closed or self._owner is None)
            self._require_open()
            self._owner = get_ident()
        try:
            with self.writer.operation():
                return method(self, *args, **kwargs)
        finally:
            self._finish_operation()

    return guarded


class _ExitCleanup:
    """Keep a live session reachable until close, independently of signals."""

    def __init__(self, recorder):
        self.recorder = recorder

    def __call__(self):
        recorder = self.recorder
        if recorder is not None and not recorder.closed:
            try:
                recorder.close(reason="process_exit")
            except Exception:
                pass


class Recorder:
    """Host-side session recorder.

    Every agent action passes through run() or record_step(); the results are
    hash-chained and HMAC-signed with a key that never enters the sandbox.
    """

    def __init__(
        self,
        session_id: str,
        workspace: str = "./workspace",
        log_dir: str = "./runs",
        key_path: str | Path | None = None,
        loop_cfg: LoopConfig | None = None,
        sandbox: Any | None = None,
        overwrite: bool = False,
        agent_id: str | None = None,
        ed25519_key_path: str | Path | None = None,
        contract: TaskContract | dict | None = None,
        goal: str | None = None,
        semantic_cfg: SemanticDriftConfig | None = None,
        embed_fn: Callable[[str], list[float]] | None = None,
        redact_patterns: list[tuple] | None = None,
        policy: SecurityPolicy | None = None,
        approver: ApprovalHandler | Callable | None = None,
        require_receipt: bool = False,
        *,
        isolation_profile: str | None = None,
        key_provider: SigningKeyProvider | None = None,
        key_ref: KeyRef | None = None,
        privacy: str = "standard",
    ) -> None:
        """Initialize a new recording session.

        Args:
            session_id: Unique identifier for this session.
            workspace: Working directory mounted or inspected during runs.
            log_dir: Destination directory for the signed log and manifest.
            key_path: Optional path to symmetric HMAC signing key.
            loop_cfg: Optional configuration thresholds for loop detection.
            sandbox: Optional execution sandbox instance (e.g. DockerSandbox).
            overwrite: Whether to overwrite existing log file of same name.
            agent_id: Optional identifier tag for the executing agent.
            ed25519_key_path: Optional path to Ed25519 private key for receipts.
            contract: Optional TaskContract instance or dictionary defining constraints.
            goal: Optional objective string for semantic drift detection.
            semantic_cfg: Optional config for semantic drift and thought repetition.
            embed_fn: Optional embedding callable mapping strings to float vectors.
            redact_patterns: Optional list of (name, regex) or (name, regex, replacement)
                tuples for custom secret redaction on top of the built-in patterns.
            policy: Optional SecurityPolicy evaluated by run() before a command executes.
                Blocked commands are never executed. None (default) changes nothing.
            approver: ApprovalHandler or synchronous callback taking one ApprovalRequest
                and returning a bool, (bool, rationale string), or ApprovalDecision.
            require_receipt: If True, raise RuntimeError when no Ed25519 private key is
                available instead of closing without a signed run receipt.
            isolation_profile: Select "docker" or "gvisor" for checked command dispatch.
                Mutually exclusive with a manually managed sandbox.
            key_provider: Resolve both signing keys once and require a receipt.
                Cannot be mixed with local key path arguments.
            key_ref: Trusted scope and version required with key_provider.
            privacy: "minimal" signs only selected operational fields. The default
                "standard" retains redacted content. Use opaque session IDs in both.
        """
        if privacy not in ("standard", "minimal"):
            raise ValueError("privacy must be 'standard' or 'minimal'")
        self._privacy = privacy
        self.log_path = Path(log_dir) / f"{session_id}.ndjson"
        self._profile = None
        self._isolation_refused = False
        if isolation_profile is not None and sandbox is not None:
            raise ValueError("Do not combine isolation_profile with sandbox")
        keys = None
        if key_provider is not None:
            if not isinstance(key_ref, KeyRef) or key_path is not None or ed25519_key_path is not None:
                raise ValueError("Use key_provider with a key_ref and no local key paths")
            workspaces = (Path(workspace),)
            mounted = getattr(sandbox, "workspace", None)
            if mounted is not None:
                workspaces += (Path(mounted),)
            evidence = (self.log_path, manifest_path(self.log_path), receipt_path(self.log_path))
            keys, files = _load_signing_keys(key_provider, key_ref, workspaces, evidence)
            protected = [*evidence, *files]
        elif key_ref is not None:
            raise ValueError("key_ref requires a key_provider")
        elif isolation_profile is not None or isinstance(sandbox, LocalLinuxSandbox):
            default_ed = (DEFAULT_ED25519_KEY_PATH if isolation_profile is not None
                          else Path.home() / ".agentbox/ed25519.key")
            protected = [
                self.log_path, Path(key_path or Path.home() / ".agentbox/key"),
                Path(ed25519_key_path or os.getenv("AGENTBOX_ED25519_KEY") or default_ed),
            ]
        if isolation_profile is not None:
            self._profile = ProductionProfile(isolation_profile, workspace, protected)
            sandbox = self._profile
        self.session_id, self.workspace, self.sandbox = (
            session_id,
            workspace,
            sandbox,
        )
        self.agent_id = agent_id
        self._redactor = Redactor(extra_patterns=redact_patterns)
        self.policy = policy
        if approver is None:
            candidate = getattr(policy, "approver", None)
            self.approver = candidate if isinstance(candidate, ApprovalHandler) else None
        elif isinstance(approver, ApprovalHandler) and callable(approver.request_approval):
            self.approver = approver
        elif callable(approver):
            self.approver = _RecorderCallback(approver)
        else:
            raise TypeError("approver must be an ApprovalHandler or a callable")
        if isinstance(sandbox, LocalLinuxSandbox):
            sandbox.protect(*protected)
        self.ed25519_key = keys.private_key if keys is not None else load_ed25519_private_key(ed25519_key_path)
        self.require_receipt = keys is not None or bool(require_receipt)
        if self.require_receipt and self.ed25519_key is None:
            raise RuntimeError(
                "agentbox: require_receipt=True, but no Ed25519 private key was found. "
                "Run 'agentbox keygen' or pass ed25519_key_path."
            )

        self.writer = ChainWriter(
            self.log_path,
            keys.hmac_key if keys is not None else load_or_create_key(key_path),
            overwrite=overwrite,
            ed25519_key=self.ed25519_key,
        )

        self.detector = LoopDetector(loop_cfg)
        self.step_index = 0
        self._condition = Condition()
        self._owner: int | None = None
        self._close_reason: str | None = None
        self._close_failures: tuple[str, ...] = ()
        self._callbacks = WeakKeyDictionary()
        self._deferred_signals = []

        if isinstance(contract, dict):
            self.contract: TaskContract | None = TaskContract.from_dict(contract)
        elif isinstance(contract, TaskContract):
            self.contract = contract
        else:
            self.contract = None

        if goal is None and self.contract and getattr(self.contract, "description", None):
            goal = self.contract.description

        self.goal = goal
        self.semantic_detector = SemanticDriftDetector(
            goal=self.goal,
            cfg=semantic_cfg,
            embed_fn=embed_fn,
        )

        self.contract_verdict: ContractVerdict | None = None
        self._budget_exceeded: dict[str, Any] | None = None
        self.start_wall_clock = time.monotonic()
        self.cumulative_duration_ms = 0

        isolation = sandbox.describe() if sandbox else {"backend": "local"}
        start = {"session_id": session_id, "isolation": isolation}

        if agent_id:
            start["agent_id"] = agent_id

        if policy is not None:
            start["policy"] = policy.describe()

        if self.contract:
            if self.contract.test_files and not self.contract.test_hashes:
                self.contract.record_test_hashes(self.workspace)
            start["contract"] = self.contract.to_dict()

        self._append("session.start", start)
        self._signal_handlers = []
        self._atexit_cleanup = _ExitCleanup(self)
        atexit.register(self._atexit_cleanup)
        _recorder_signals.register(self)

    @property
    def closed(self) -> bool:
        return self._close_reason is not None

    @property
    def close_reason(self) -> str | None:
        """The first close request, including automatic contract stops."""
        return self._close_reason

    def _append(self, kind: str, data: dict) -> None:
        # Project a copy only at the signing boundary. Approval, detection and
        # execution still need the real command and observation.
        if self._privacy == "minimal":
            data = minimal_data(kind, data, session_id=self.session_id)
        elif kind in ("approval.requested", "approval.decision"):
            data, _ = self._redactor.redact_value(data)
        self.writer.append(kind, data)

    def _require_open(self):
        if self.closed:
            raise RecorderClosedError("Recorder is closed")

    def _pending_callbacks(self, adapter) -> dict:
        """Pending payloads belong to the session and expire on either owner's close."""
        with self._condition:
            if self.closed:
                return {}
            return self._callbacks.setdefault(adapter, {})

    @_recording
    def _record_metadata(self, event: str, data: dict) -> None:
        self._append(event, data)

    @_recording
    def set_goal(self, goal: str | None) -> None:
        """Set or update the goal for semantic drift detection."""
        self.goal = goal
        if self.semantic_detector:
            self.semantic_detector.set_goal(goal)

    @_recording
    def record_step(
        self,
        *,
        command: str,
        stdout: str = "",
        stderr: str = "",
        exit_code: int = 0,
        thought: str = "",
        tool: str | None = None,
        duration_ms: int = 0,
        timed_out: bool = False,
        output_limit_exceeded: bool = False,
        parent_step: int | None = None,
        usage: dict | None = None,
        workspace_hash_val: str | None = None,
    ) -> dict[str, Any]:
        """Record an already-executed action (e.g. from an agent framework callback).

        Args:
            command: Shell command string that was executed.
            stdout: Standard output produced by the command.
            stderr: Standard error produced by the command.
            exit_code: Process exit code.
            thought: Reasoning text or chain-of-thought preceding the action.
            tool: Optional identifier for tool or framework invoking the command.
            duration_ms: Execution duration in milliseconds.
            timed_out: Whether command timed out during execution.
            output_limit_exceeded: Whether output exceeded byte limits.
            parent_step: Optional parent step index in hierarchical runs.
            usage: Optional token or resource usage statistics dict.
            workspace_hash_val: Precomputed workspace SHA-256 hash string.

        Returns:
            dict[str, Any]: Observation dict and any loop detection signals.
        """
        duration_ms = max(int(duration_ms), 0)
        self.step_index += 1

        command, stdout, stderr, redactions = self._redactor.redact_all(
            command, stdout, stderr
        )
        thought, t_counts = self._redactor.redact(thought)
        redactions = merge_counts(redactions, t_counts)

        sig, cls = error_signature(stderr, exit_code)
        ws_hash = (
            workspace_hash_val
            if workspace_hash_val is not None
            else workspace_hash(self.workspace)
        )

        out_stream = _make_stream_record(stdout)
        err_stream = _make_stream_record(stderr)

        obs = {
            "command": command,
            "command_fingerprint": fingerprint(command),
            "exit_code": exit_code,
            "timed_out": timed_out,
            "output_limit_exceeded": output_limit_exceeded,
            "stdout": out_stream,
            "stderr": err_stream,
            "error_signature": sig,
            "error_class": cls,
            "workspace_hash": ws_hash,
            "duration_ms": duration_ms,
            "redactions": redactions,
        }

        step = {
            "session_id": self.session_id,
            "step_index": self.step_index,
            "thought": thought,
            **obs,
        }

        if self.agent_id:
            step["agent_id"] = self.agent_id

        if tool:
            step["tool"] = tool

        if parent_step is not None:
            step["parent_step_index"] = int(parent_step)

        if usage:
            step["usage"] = {str(k): int(v) for k, v in usage.items()}

        self._append("step", step)

        self.cumulative_duration_ms += duration_ms
        signals = list(self.detector.observe(step))
        if self.semantic_detector and thought:
            signals.extend(self.semantic_detector.observe(thought, self.step_index))

        for signal in signals:
            self._append(
                "analysis.signal",
                {"step_index": self.step_index, **signal},
            )

        self._enforce_contract_budgets()

        return {"observation": obs, "signals": signals}

    @_recording
    def record_tool_call(
        self,
        *,
        tool_name: str,
        tool_source: str,
        arguments: Any = None,
        result: Any = None,
        duration_ms: int = 0,
        is_error: bool = False,
        thought: str = "",
        parent_step: int | None = None,
        usage: dict | None = None,
        workspace_hash_val: str | None = None,
    ) -> dict[str, Any]:
        """Record an already-executed tool call (for example an MCP tool call).

        It is one step: it takes the next `step_index`, counts toward the
        contract's max_steps and feeds the loop detector, the same as a shell
        command. `arguments` and `result` may be any JSON-like value. Secrets
        are removed before anything is written, and a value larger than
        64 KB is cut to its head and tail with its size and SHA-256 kept.

        `tool_source` is free text. Suggested forms: "mcp:<server>"
        (for example "mcp:github"), "builtin", "langchain", "function".
        """
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")

        if not isinstance(tool_source, str) or not tool_source.strip():
            raise ValueError(
                "tool_source must be a non-empty string "
                "(for example 'mcp:github')"
            )

        duration_ms = max(int(duration_ms), 0)

        self.step_index += 1

        tool_name, c_name = self._redactor.redact(tool_name)
        tool_source, c_src = self._redactor.redact(tool_source)
        thought, c_thought = self._redactor.redact(thought)

        args, c_args = self._redactor.redact_value(to_jsonable(arguments))
        res, c_res = self._redactor.redact_value(to_jsonable(result))

        redactions = merge_counts(
            c_name,
            c_src,
            c_thought,
            c_args,
            c_res,
        )

        ws_hash = (
            workspace_hash_val
            if workspace_hash_val is not None
            else workspace_hash(self.workspace)
        )

        # The loop detector sees the same call on unchanged files as a repeat.
        # The fingerprint is exact, not normalized like a command's.
        err_text = as_text(res) if is_error else ""
        sig, _cls = error_signature(err_text, 1 if is_error else 0)

        observed = {
            "command_fingerprint": hashlib.sha256(
                f"tool {tool_source} {tool_name} ".encode()
                + serialize(args)
            ).hexdigest()[:16],
            "workspace_hash": ws_hash,
            "exit_code": 1 if is_error else 0,
            "error_signature": sig,
        }

        args, args_cut = cap_payload(args, MAX_PAYLOAD_BYTES)
        res, res_cut = cap_payload(res, MAX_PAYLOAD_BYTES)

        call = {
            "session_id": self.session_id,
            "step_index": self.step_index,
            "tool_name": tool_name,
            "tool_source": tool_source,
            "arguments": args,
            "result": res,
            "is_error": bool(is_error),
            "duration_ms": duration_ms,
            "thought": thought,
            "workspace_hash": ws_hash,
            "redactions": redactions,
        }

        if args_cut:
            call["arguments_truncated"] = True

        if res_cut:
            call["result_truncated"] = True

        if self.agent_id:
            call["agent_id"] = self.agent_id

        if parent_step is not None:
            call["parent_step_index"] = int(parent_step)

        if usage:
            call["usage"] = {str(k): int(v) for k, v in usage.items()}

        self._append("tool.call", call)

        self.cumulative_duration_ms += duration_ms
        signals = list(self.detector.observe(observed))
        if self.semantic_detector and thought:
            signals.extend(self.semantic_detector.observe(thought, self.step_index))

        for signal in signals:
            self._append(
                "analysis.signal",
                {"step_index": self.step_index, **signal},
            )

        self._enforce_contract_budgets()

        return {"observation": call, "signals": signals}

    def _redact_observation(self, obs: dict[str, Any]) -> dict[str, int]:
        """Apply this recorder's redactor (including custom patterns) to an observation dict."""
        cmd = obs.get("command", "")
        out_rec = obs.get("stdout") or {}
        err_rec = obs.get("stderr") or {}
        out_text = out_rec.get("text", "") if isinstance(out_rec, dict) else str(out_rec)
        err_text = err_rec.get("text", "") if isinstance(err_rec, dict) else str(err_rec)

        cmd_clean, out_clean, err_clean, extra_counts = self._redactor.redact_all(
            cmd, out_text, err_text
        )
        if not extra_counts:
            return {}

        if cmd_clean != cmd:
            obs["command"] = cmd_clean
            obs["command_fingerprint"] = fingerprint(cmd_clean)

        if isinstance(out_rec, dict) and out_clean != out_text:
            out_rec["text"] = out_clean
            out_rec["sha256"] = hashlib.sha256(out_clean.encode()).hexdigest()

        if isinstance(err_rec, dict) and err_clean != err_text:
            err_rec["text"] = err_clean
            err_rec["sha256"] = hashlib.sha256(err_clean.encode()).hexdigest()
            sig, cls = error_signature(err_clean, obs.get("exit_code", 0))
            obs["error_signature"] = sig
            obs["error_class"] = cls

        return extra_counts

    def _enforce_contract_budgets(self, *, before_dispatch: bool = False) -> dict[str, Any] | None:
        if self.contract is None:
            return None
        with self._condition:
            if before_dispatch:
                self._require_open()
            elif self.closed:
                return None
            violation = self.contract.check_budgets(
                self.step_index,
                self.cumulative_duration_ms / 1000.0,
                time.monotonic() - self.start_wall_clock,
                before_dispatch=before_dispatch,
            )
            if violation:
                self._budget_exceeded = violation
                self.close(reason=f"contract_budget_exceeded:{violation['limit']}")
            return violation

    def _budget_refusal(self, command: str, violation: dict[str, Any]) -> dict[str, Any]:
        """Return a simulated observation. Only the verdict and stop enter the log."""
        limit = violation["limit"]
        result = self._refusal(command, "ContractBudgetExceeded", limit, f"Contract budget exhausted ({limit}).")
        result["budget_exceeded"] = violation.copy()
        return result

    def _refusal(self, command: str, kind: str, reason: str, message: str) -> dict[str, Any]:
        command, redactions = self._redactor.redact(command)
        return {
            "blocked": True,
            "signals": [],
            "sandbox": None,
            "observation": {
                "command": command,
                "command_fingerprint": fingerprint(command),
                "exit_code": 126,
                "timed_out": False,
                "output_limit_exceeded": False,
                "stdout": _make_stream_record(""),
                "stderr": _make_stream_record(message),
                "error_signature": f"{kind}:{reason}",
                "error_class": kind,
                "workspace_hash": None,
                "duration_ms": 0,
                "redactions": redactions,
            },
        }

    @_recording
    def run(
        self,
        command: str,
        thought: str = "",
        timeout_s: int = 60,
        *,
        tool: str | None = None,
        parent_step: int | None = None,
        usage: dict | None = None,
    ) -> dict[str, Any]:
        """Run a command in the sandbox/workspace and record the step.

        Args:
            command: Shell command string to execute.
            thought: Reasoning text or chain-of-thought preceding the action.
            timeout_s: Process execution timeout in seconds.
            tool: Optional tool name tag.
            parent_step: Optional parent step index in hierarchical runs.
            usage: Optional usage metric dictionary.

        Returns:
            dict[str, Any]: Contains 'observation', 'signals', and optional 'sandbox' metrics.
        """
        if self.policy is not None:
            # Do not prompt an operator or consume a policy step for a command
            # that is already outside the contract.
            violation = self._enforce_contract_budgets(before_dispatch=True)
            if violation:
                return self._budget_refusal(command, violation)
            blocked = self._apply_policy(
                command, thought, tool=tool, parent_step=parent_step, usage=usage
            )
            if blocked is not None:
                return blocked

        sandbox = self.sandbox
        if self._profile is not None:
            self._require_open()
            violation = self._enforce_contract_budgets(before_dispatch=True)
            if violation:
                return self._budget_refusal(command, violation)
            try:
                sandbox = self._profile.prepare()
            except IsolationRefused as error:
                self._isolation_refused = True
                self.close(reason=f"isolation_refused:{error.reason}")
                evidence = {**self._profile.describe(), "runtime": error.runtime,
                            "runtime_status": error.status, "reason": error.reason}
                self._append("sandbox.refused", evidence)
                result = self._refusal(command, "IsolationRefused", error.reason, str(error))
                result["isolation"] = evidence
                return result

        # A close or budget expiry during approval or inspection wins.
        with self._condition:
            self._require_open()
            violation = self._enforce_contract_budgets(before_dispatch=True)
            if not violation:
                self.step_index += 1
        if violation:
            return self._budget_refusal(command, violation)
        if sandbox:
            obs = sandbox.run(command, timeout_s)
            if self._profile is not None:
                obs["isolation"] = {**self._profile.describe(), "runtime": self._profile.runtime,
                                    "runtime_status": "verified"}
        else:
            obs = run_command(command, self.workspace, timeout_s)

        sbx = obs.pop("sandbox", None)
        if "duration_ms" in obs:
            obs["duration_ms"] = max(int(obs["duration_ms"]), 0)

        extra_counts = self._redact_observation(obs)
        thought, t_counts = self._redactor.redact(thought)
        redactions = merge_counts(obs.get("redactions", {}), extra_counts, t_counts)
        obs["redactions"] = redactions

        step = {
            "session_id": self.session_id,
            "step_index": self.step_index,
            "thought": thought,
            **obs,
            "redactions": redactions,
        }

        if self.agent_id:
            step["agent_id"] = self.agent_id

        if tool:
            step["tool"] = tool

        if parent_step is not None:
            step["parent_step_index"] = int(parent_step)

        if usage:
            step["usage"] = {
                str(k): int(v) for k, v in usage.items()
            }

        self._append("step", step)

        if sbx:
            metrics = {
                k: sbx.get(k)
                for k in (
                    "mem_bytes",
                    "mem_limit_bytes",
                    "mem_pct",
                    "cpu_pct",
                    "pids",
                )
            }

            self._append(
                "sandbox.resource",
                {"step_index": self.step_index, **metrics},
            )

            kind = _crash_kind(sbx)

            if kind:
                self._append(
                    "sandbox.crash",
                    {
                        "step_index": self.step_index,
                        "kind": kind,
                        "exit_code": obs.get("exit_code"),
                        **sbx,
                    },
                )

        egress_events = obs.pop("egress_events", None)

        if egress_events:
            for event in egress_events:
                self._append(
                    "network.egress",
                    {"step_index": self.step_index, **event},
                )

        self.cumulative_duration_ms += obs.get("duration_ms", 0)
        signals = list(self.detector.observe(step))
        if self.semantic_detector and thought:
            signals.extend(self.semantic_detector.observe(thought, self.step_index))

        for signal in signals:
            self._append(
                "analysis.signal",
                {"step_index": self.step_index, **signal},
            )

        self._enforce_contract_budgets()

        return {
            "observation": obs,
            "signals": signals,
            "sandbox": sbx,
        }

    def _policy_event(self, command, thought, decision, approval, tool, parent_step, usage):
        """Build the (redacted) data for a policy.blocked / policy.approved event."""
        cmd, _out, _err, redactions = self._redactor.redact_all(command, "", "")
        thought, t_counts = self._redactor.redact(thought)
        matched, m_counts = self._redactor.redact(decision.matched or "")

        event = {
            "session_id": self.session_id,
            "step_index": self.step_index + 1,
            "thought": thought,
            "command": cmd,
            "command_fingerprint": fingerprint(cmd),
            "action": decision.action.value,
            "rule": decision.rule,
            "reason": decision.reason,
            "approval": approval,
            "redactions": merge_counts(redactions, t_counts, m_counts),
        }

        if decision.matched:
            event["matched"] = matched

        if self.agent_id:
            event["agent_id"] = self.agent_id

        if tool:
            event["tool"] = tool

        if parent_step is not None:
            event["parent_step_index"] = int(parent_step)

        if usage:
            event["usage"] = {str(k): int(v) for k, v in usage.items()}

        return event

    def _apply_policy(self, command, thought, *, tool, parent_step, usage):
        """Evaluate the policy before execution.

        Returns None when the command may run. Otherwise the command is NOT executed: a signed
        policy.blocked event is written and a simulated error observation is returned.
        """
        decision = self.policy.evaluate(command, self.workspace)
        if decision.action is PolicyAction.ALLOW:
            return None

        approval = None
        if decision.action is PolicyAction.REQUIRE_APPROVAL:
            handler = self.approver
            if handler is None and isinstance(getattr(self.policy, "approver", None), ApprovalHandler):
                handler = self.policy.approver
            if handler is not None:
                # HITL approval workflow: emit approval.requested, await operator, emit approval.decision
                req = ApprovalRequest(
                    command=command,
                    command_fingerprint=fingerprint(command),
                    rule=decision.rule,
                    reason=decision.reason,
                    step_index=self.step_index + 1,
                    thought=thought,
                    tool=tool,
                    timeout_s=getattr(handler, "timeout_s", None),
                )
                self._append("approval.requested", req.to_dict())

                dec = handler.request_approval(req)
                self._append("approval.decision", dec.to_dict())
                approval = "approved" if dec.approved else "denied"
            else:
                approval = self.policy.request_approval(command, decision)

        self._require_open()
        event = self._policy_event(
            command, thought, decision, approval, tool, parent_step, usage
        )

        if approval == "approved":
            # Keep the actual approval decision even if the wait used up the
            # deadline. Only authorize execution while the contract permits it.
            violation = self._enforce_contract_budgets(before_dispatch=True)
            if violation:
                return self._budget_refusal(command, violation)
            self._append("policy.approved", event)
            return None

        self.step_index += 1
        self._append("policy.blocked", event)

        message = (
            f"agentbox policy blocked this command ({decision.rule}): {decision.reason}."
        )
        if decision.action is PolicyAction.REQUIRE_APPROVAL:
            message += " Approval is required and was not granted."

        ws_hash = workspace_hash(self.workspace)
        sig = f"PolicyViolation:{fingerprint(decision.rule)}"
        obs = {
            "command": event["command"],
            "command_fingerprint": event["command_fingerprint"],
            "exit_code": 126,
            "timed_out": False,
            "output_limit_exceeded": False,
            "stdout": _make_stream_record(""),
            "stderr": _make_stream_record(message),
            "error_signature": sig,
            "error_class": "PolicyViolation",
            "workspace_hash": ws_hash,
            "duration_ms": 0,
            "redactions": event["redactions"],
        }

        # A blocked attempt still counts as a step and feeds the loop detector.
        observed = {
            "command_fingerprint": obs["command_fingerprint"],
            "workspace_hash": ws_hash,
            "exit_code": 126,
            "error_signature": sig,
        }
        signals = list(self.detector.observe(observed))
        if self.semantic_detector and event["thought"]:
            signals.extend(
                self.semantic_detector.observe(event["thought"], self.step_index)
            )

        for signal in signals:
            self._append(
                "analysis.signal",
                {"step_index": self.step_index, **signal},
            )

        self._enforce_contract_budgets()

        return {
            "observation": obs,
            "signals": signals,
            "sandbox": None,
            "blocked": True,
            "policy": decision.to_dict(),
        }

    def _close_on_signal(self, reason, finished, terminating: bool) -> bool:
        """Request close without waiting on an operation that may need this thread."""
        with self._condition:
            first = self._request_close(reason)
            if self._owner is not None:
                # Never reenter a write or terminate before sealing. A callable
                # must run on the main thread and may itself unblock a worker.
                if self._owner == get_ident() or terminating:
                    self._deferred_signals.append(finished)
                    return True
                return False
            if not first:
                return False
            self._owner = get_ident()
        self._finish_operation()
        return False

    def _request_close(self, reason):
        if self.closed:
            return False
        self._close_reason = reason if reason is not None else "done"
        self._callbacks.clear()
        self._condition.notify_all()
        return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self.close(reason="done")
        else:
            try:
                self.close(reason=f"exception:{exc_type.__name__}")
            except Exception:
                if not self._close_failures:
                    raise
                _note_close_failure(exc_val, self._close_failures)
        return False

    def close(self, reason: str = "done") -> None:
        """Close the recording session and write the signed manifest and receipt.

        Args:
            reason: Explanation of why the session finished.
        """
        with self._condition:
            first = self._request_close(reason)
            if self._owner == get_ident():
                # In particular, contract stops and reentrant approvals must
                # let the active operation finish writing before sealing.
                return
            if not first or self._owner is not None:
                self._condition.wait_for(lambda: self._owner is None)
                _recorder_signals.restore_idle()
                if self._close_failures:
                    stages = ", ".join(self._close_failures)
                    raise RuntimeError(f"Recorder finalization failed during {stages}")
                return
            self._owner = get_ident()
        self._finish_operation()

    def _finish_operation(self):
        with self._condition:
            if self.writer.failed:
                self._request_close("evidence_write_failed")
            if not self.closed:
                self._owner = None
                self._condition.notify_all()
                return
        try:
            self._finalize()
        finally:
            with self._condition:
                self._owner = None
                self._condition.notify_all()
            pending, self._deferred_signals = self._deferred_signals, []
            for forward in pending:
                forward()

    def _finalize(self) -> None:
        # Only the close owner reaches here. Contract assertions may still need
        # the sandbox, so release it after the last attempt to seal the log.
        failures: list[tuple[str, BaseException]] = []
        if self.writer.failed:
            # An operation is already propagating its original storage error.
            # Do not evaluate commands or append anything to an uncertain log.
            self._cleanup(failures)
            self._close_failures = ("evidence write", *(name for name, _ in failures))
            return
        stage = "log access"
        try:
            with self.writer.operation():
                if self.contract:
                    stage = "contract evaluation"
                    try:
                        self._evaluate_contract()
                    except Exception as error:
                        # No verdict write has started. Record the failed evaluation
                        # without exposing exception text or fabricating results.
                        failures.append((stage, error))
                        self.contract_verdict = ContractVerdict(
                            passed=False,
                            summary="Contract evaluation failed",
                            budget_exceeded=self._budget_exceeded,
                        )
                    stage = "contract.verdict"
                    self._append("contract.verdict", self.contract_verdict.to_dict())
                stage = "session.end"
                self._write_end()
                stage = "manifest"
                self.writer.write_manifest()
                stage = "receipt"
                self._finish_receipt()
        except BaseException as error:
            # An append can fail after writing bytes. Never resume this sequence.
            failures.append((stage, error))
        finally:
            self._cleanup(failures)

        if failures:
            # Retain no exceptions or tracebacks on the recorder.
            self._close_failures = tuple(name for name, _ in failures)
            primary = failures[0][1]
            if len(failures) > 1:
                _note_close_failure(primary, self._close_failures[1:])
            raise primary

    def _cleanup(self, failures: list[tuple[str, BaseException]]) -> None:
        try:
            if self.sandbox is not None:
                self.sandbox.stop()
        except BaseException as error:
            failures.append(("sandbox.stop", error))
        self._atexit_cleanup.recorder = None
        _recorder_signals.unregister(self)
        try:
            atexit.unregister(self._atexit_cleanup)
        except BaseException as error:
            failures.append(("atexit.unregister", error))

    def _evaluate_contract(self) -> None:
        if self._isolation_refused:
            self.contract_verdict = ContractVerdict(
                passed=False, summary="Isolation refused before dispatch. Assertions skipped."
            )
            return
        self.contract_verdict = self.contract.evaluate(
            workspace=self.workspace,
            steps=self.step_index,
            cumulative_duration_s=self.cumulative_duration_ms / 1000.0,
            elapsed_wall_clock_s=time.monotonic() - self.start_wall_clock,
            sandbox=self.sandbox,
            budget_exceeded=self._budget_exceeded,
        )

    def _write_end(self) -> None:
        end_data: dict[str, Any] = {"reason": self.close_reason, "steps": self.step_index}
        if not self.ed25519_key:
            end_data["receipt_created"] = False
            end_data["receipt_skipped_reason"] = "no_ed25519_key"

        self._append("session.end", end_data)

    def _finish_receipt(self) -> None:
        if self.ed25519_key:
            if self.writer.write_receipt(session_id=self.session_id) is None:
                raise RuntimeError("Recorder did not create the configured receipt")
        elif self.require_receipt:
            raise RuntimeError(
                "agentbox: require_receipt=True, but no Ed25519 key is available; "
                "cannot create receipt. Run 'agentbox keygen' or pass ed25519_key_path."
            )
        else:
            warnings.warn(
                "agentbox: no Ed25519 key found, receipt not created. "
                "Run 'agentbox keygen' to enable third-party verification.",
                UserWarning,
                stacklevel=2,
            )
