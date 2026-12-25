"""Signed metadata from OpenAI Agents SDK callbacks. No global registration on import."""

from __future__ import annotations

import hashlib
import threading
import time
from contextlib import suppress
from typing import TYPE_CHECKING, Any

from ..recorder import Recorder, RecorderClosedError

if TYPE_CHECKING:
    from agents.tracing import TracingProcessor


def _id(value: str | None) -> str | None:
    # SDK identifiers may be supplied by the caller.
    return hashlib.sha256(value.encode()).hexdigest() if value else None


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


class _Callbacks:
    """Serialize callbacks for a single caller-owned recorder."""

    def __init__(self, recorder: Recorder):
        self.recorder = recorder
        self._lock = threading.RLock()
        self._stopped = False

    @property
    def _pending(self) -> dict[tuple[str, str], tuple[str, float]]:
        return self.recorder._pending_callbacks(self)

    def _label(self, value: Any, fallback: str = "unknown") -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            return fallback
        return self.recorder._redactor.redact(value)[0]

    def _append(self, event: str, data: dict) -> None:
        with suppress(RecorderClosedError):
            self.recorder._record_metadata(event, data)

    def on_trace_start(self, trace):
        with self._lock:
            if not self._stopped:
                self._append(
                    "openai.trace", {"trace": _id(trace.trace_id), "state": "started"}
                )

    def _interrupt(self, trace_id: str | None) -> None:
        for key, (kind, _) in list(self._pending.items()):
            trace, span = key
            if trace_id is None or trace_id == trace:
                self._append(
                    "openai.span",
                    {
                        "trace": _id(trace),
                        "span": _id(span),
                        "kind": kind,
                        "state": "interrupted",
                    },
                )
                self._pending.pop(key, None)

    def on_trace_end(self, trace):
        with self._lock:
            if not self._stopped:
                self._interrupt(trace.trace_id)
                self._append(
                    "openai.trace", {"trace": _id(trace.trace_id), "state": "ended"}
                )

    def on_span_start(self, span):
        with self._lock:
            kind = span.span_data.type
            if self._stopped or self.recorder.closed:
                return
            if kind in (
                "agent",
                "generation",
                "response",
                "function",
                "handoff",
                "mcp_tools",
            ):
                self._pending.setdefault(
                    (span.trace_id, span.span_id), (kind, time.monotonic())
                )

    def _tool(self, name, server, context, state, duration):
        source = "openai-agents" if server is None else "mcp:" + self._label(server)
        with suppress(RecorderClosedError):
            self.recorder.record_tool_call(
                tool_name=self._label(name, "tool"),
                tool_source=source,
                arguments={"openai": context},
                result={"state": state},
                duration_ms=duration,
                is_error=state in {"failed", "incomplete", "interrupted"},
            )

    def on_span_end(self, span):
        with self._lock:
            started = self._pending.pop((span.trace_id, span.span_id), None)
            if not started or self._stopped or self.recorder.closed:
                return
            kind, start = started
            data = span.span_data
            elapsed = max(0, int((time.monotonic() - start) * 1000))
            context = {
                "trace": _id(span.trace_id),
                "span": _id(span.span_id),
                "parent": _id(span.parent_id),
            }
            state = "failed" if span.error is not None else "completed"
            if kind == "function":
                mcp = data.mcp_data
                server = None if mcp is None else (_field(mcp, "server") or "unknown")
                self._tool(data.name, server, context, state, elapsed)
                return

            event = dict(context, kind=kind, state=state, duration_ms=elapsed)
            if kind == "agent":
                event["name"] = self._label(data.name)
            elif kind == "handoff":
                event.update(
                    from_agent=self._label(data.from_agent),
                    to_agent=self._label(data.to_agent),
                )
            elif kind == "mcp_tools":
                event["server"] = self._label(data.server)
            elif kind in ("generation", "response"):
                usage = data.usage or {}
                event["usage"] = {
                    k: usage[k]
                    for k in ("input_tokens", "output_tokens", "total_tokens")
                    if isinstance(usage, dict)
                    and type(usage.get(k)) is int
                    and usage[k] >= 0
                }
                if kind == "generation":
                    event["model"] = self._label(data.model)
            self._append("openai.span", event)

            # Responses API hosted MCP calls are output items, not local function spans.
            if kind == "response":
                for index, item in enumerate(_field(data.response, "output") or ()):
                    if self.recorder.closed:
                        break
                    if _field(item, "type") != "mcp_call":
                        continue
                    status = _field(item, "status")
                    if _field(item, "error") is not None:
                        status = "failed"
                    elif status not in ("completed", "failed", "incomplete"):
                        status = "incomplete"
                    self._tool(
                        _field(item, "name"),
                        _field(item, "server_label") or "unknown",
                        dict(context, output_index=index),
                        status,
                        0,
                    )

    def force_flush(self):
        # Recorder writes synchronously. Wait for the active callback to finish.
        with self._lock:
            pass

    def shutdown(self):
        with self._lock:
            self._stopped = True
            self._interrupt(None)


def create_processor(recorder: Recorder) -> TracingProcessor:
    """Create an SDK processor. The caller registers it and owns recorder.close()."""
    try:
        from agents.tracing import TracingProcessor
    except ModuleNotFoundError as exc:
        if exc.name not in {"agents", "agents.tracing"}:
            raise
        raise ImportError(
            'Install with pip install "agentboxx[openai-agents]"'
        ) from exc

    class AgentboxxTracingProcessor(_Callbacks, TracingProcessor):
        pass

    return AgentboxxTracingProcessor(recorder)
