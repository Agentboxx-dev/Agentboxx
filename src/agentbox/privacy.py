"""Allowlisted event views for minimal recording and unsigned exports."""
import hashlib


_OMITTED = "[omitted]"
_BUDGETS = ("max_steps", "max_duration_s", "deadline_s")
_SIGNALS = ("loop.exact", "loop.error_repeat", "loop.no_progress", "loop.cycle",
            "semantic_loop", "goal_drift")
_REFUSALS = ("wrong_container", "invalid_runtime", "wrong_runtime", "not_running",
             "unsafe_controls", "workspace_overlap", "invalid_container_id",
             "launch_failed", "inspection_failed")
_STOPS = (
    "done", "chain_end", "final_answer", "max_steps", "process_exit", "evidence_write_failed",
    "signal_sigint", "signal_sigterm", "signal_sighup", "interrupted",
    *(f"contract_budget_exceeded:{name}" for name in _BUDGETS),
    *(f"isolation_refused:{reason}" for reason in _REFUSALS),
    *(f"terminated: {kind}" for kind in _SIGNALS),
)


def _choice(value, choices):
    return value if isinstance(value, str) and value in choices else _OMITTED


def _metrics(data, *names):
    # Export inputs can be older logs with unexpected types in numeric fields.
    return {k: data[k] for k in names if type(data.get(k)) in (bool, int, float)}


def _isolation(data):
    result = {"backend": _choice(data.get("backend"), ("local", "local_linux", "docker", "gvisor"))}
    for key in ("runtime", "requested_runtime"):
        if key in data:
            result[key] = _choice(data[key], ("runc", "runsc"))
    if "runtime_status" in data:
        result["runtime_status"] = _choice(data["runtime_status"],
                                           ("requested", "verified", "unavailable", "unknown", "mismatch"))
    return result


def _stream(data):
    # Never keep the digest of withheld text. Preserve byte counts and cap flags.
    return {**_metrics(data, "total_chars", "total_bytes", "truncated"),
            "text": "", "sha256": hashlib.sha256(b"").hexdigest()}


def minimal_data(kind: str, data: dict, *, session_id: str) -> dict:
    """Construct a new payload. Unrecognized fields never pass through by default."""
    step = _metrics(data, "step_index", "parent_step_index", "duration_ms")
    if kind == "session.start":
        start = {"privacy": "minimal", "session_id": session_id,
                 "isolation": _isolation(data.get("isolation") or {})}
        if data.get("contract"):
            start["contract"] = _metrics(data["contract"], *_BUDGETS)
        return start
    if kind == "step":
        result = {
            **step, "session_id": session_id, "command": _OMITTED, "thought": "",
            "command_fingerprint": _OMITTED, "workspace_hash": _OMITTED,
            "stdout": _stream(data.get("stdout") or {}), "stderr": _stream(data.get("stderr") or {}),
            "error_signature": None, "error_class": None,
            **_metrics(data, "exit_code", "timed_out", "output_limit_exceeded"),
        }
        if data.get("isolation"):
            result["isolation"] = _isolation(data["isolation"])
        return result
    if kind in ("tool.call", "tool_call", "tool-call"):
        return {**step, "session_id": session_id, "tool_name": _OMITTED, "tool_source": _OMITTED,
                "arguments": _OMITTED, "result": _OMITTED,
                **_metrics(data, "is_error", "arguments_truncated", "result_truncated")}
    if kind == "analysis.signal":
        return {**step, **_metrics(data, "count"), "kind": _choice(data.get("kind"), _SIGNALS),
                "severity": _choice(data.get("severity"), ("critical", "warn", "info")), "hint": _OMITTED}
    if kind in ("approval.requested", "policy.blocked", "policy.approved"):
        fields = {**step, "command": _OMITTED, "command_fingerprint": _OMITTED,
                  "rule": _OMITTED, "reason": _OMITTED}
        if kind == "approval.requested":
            return {**fields, **_metrics(data, "requested_at", "timeout_s")}
        approval = data.get("approval")
        return {**fields, "session_id": session_id,
                "action": _choice(data.get("action"), ("deny", "require_approval")),
                "approval": None if approval is None else _choice(
                    approval, ("approved", "denied", "not_configured", "error"))}
    if kind == "approval.decision":
        return {**_metrics(data, "approved", "decision_at", "timed_out"),
                "approver": _OMITTED, "rationale": _OMITTED}
    if kind == "contract.verdict":
        verdict = {**_metrics(data, "passed"), "summary": _OMITTED,
                   "assertions": [{"name": _OMITTED, "kind": _OMITTED, **_metrics(a, "passed")}
                                  for a in data.get("assertions", [])]}
        budget = data.get("budget_exceeded")
        if budget:
            verdict["budget_exceeded"] = {**_metrics(budget, "budget", "actual"),
                                          "limit": _choice(budget.get("limit"), _BUDGETS)}
        return verdict
    if kind == "sandbox.refused":
        return {**_isolation(data), "reason": _choice(data.get("reason"), _REFUSALS)}
    if kind == "sandbox.resource":
        return {**step, **_metrics(data, "mem_bytes", "mem_limit_bytes", "mem_pct", "cpu_pct", "pids")}
    if kind == "sandbox.crash":
        return {**step, **_metrics(data, "exit_code", "oom_killed", "oom_events", "running"),
                "kind": _choice(data.get("kind"), ("oom_kill", "container_stopped", "timeout",
                                                    "output_limit", "signal", "supervisor_error"))}
    if kind == "network.egress":
        return {**step, "host": _OMITTED, "method": _OMITTED, **_metrics(data, "port", "allowed")}
    if kind in ("openai.trace", "openai.span"):
        return {**_metrics(data, "duration_ms"), "state": _choice(data.get("state"), (
            "started", "ended", "completed", "failed", "interrupted", "incomplete"))}
    if kind in ("session.end", "session.recovered"):
        reason = data.get("reason")
        stop = _choice(reason, _STOPS)
        if isinstance(reason, str) and reason.startswith("exception:"):
            stop = "exception"
        end = {"reason": stop, **_metrics(data, "steps", "receipt_created", "recovered_at")}
        if data.get("receipt_skipped_reason") == "no_ed25519_key":
            end["receipt_skipped_reason"] = "no_ed25519_key"
        return end
    return {}


def minimal_view(event: dict) -> dict:
    """Unsigned projection for reports and CSV. Exclude IDs, signatures and unknown payloads."""
    kind = event["event_type"]
    return {"event_type": kind, **_metrics(event, "ts"),
            "data": minimal_data(kind, event.get("data") or {}, session_id=_OMITTED)}
