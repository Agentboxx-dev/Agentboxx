"""Offline SDK callbacks, without configuring a network exporter."""

import json
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

from agentbox import Recorder
from agentbox.integrations.openai_agents import create_processor
from agentbox.signer import (
    generate_ed25519_keypair,
    receipt_path,
    verify_log,
    verify_receipt,
)

ROOT = Path(__file__).resolve().parents[1]


def test_missing_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "agents", None)
    monkeypatch.setitem(sys.modules, "agents.tracing", None)
    with pytest.raises(ImportError, match=r"agentboxx\[openai-agents\]"):
        create_processor(None)


@pytest.fixture
def sdk(tmp_path, monkeypatch):
    tracing = pytest.importorskip("agents.tracing")
    from agents.tracing import setup
    from agents.tracing.provider import DefaultTraceProvider

    provider = DefaultTraceProvider()
    provider.set_disabled(False)
    monkeypatch.setattr(setup, "GLOBAL_TRACE_PROVIDER", provider)
    private, public = generate_ed25519_keypair(
        tmp_path / "private", tmp_path / "public"
    )
    key = tmp_path / "key"
    with Recorder(
        "offline",
        workspace=str(tmp_path / "workspace"),
        log_dir=str(tmp_path),
        key_path=key,
        ed25519_key_path=private,
    ) as recorder:
        processor = create_processor(recorder)
        assert isinstance(processor, tracing.TracingProcessor)
        tracing.set_trace_processors([processor])
        try:
            yield tracing, processor, recorder
        finally:
            processor.shutdown()
    assert verify_log(recorder.log_path, bytes.fromhex(key.read_text())) == ([], [])
    assert not verify_receipt(
        recorder.log_path, receipt_path(recorder.log_path), public
    )[0]
    validator = jsonschema.Draft202012Validator(
        json.loads((ROOT / "docs/schema.json").read_text())
    )
    for row in recorder.log_path.read_text().splitlines():
        validator.validate(json.loads(row))
    jsonschema.validate(
        json.loads((tmp_path / "offline.manifest.json").read_text()),
        json.loads((ROOT / "docs/manifest.schema.json").read_text()),
    )


def events(recorder, kind):
    records = [
        json.loads(row)["event"] for row in recorder.log_path.read_text().splitlines()
    ]
    return [e["data"] for e in records if e["event_type"] == kind]


def test_agent_handoff_and_generation(sdk):
    t, _, rec = sdk
    with t.trace("demo"), t.agent_span("triage"):
        with t.generation_span(
            model="offline", usage={"input_tokens": 3, "unexpected": 42}
        ):
            pass
        with t.handoff_span("triage", "support"):
            pass
    generation, handoff, agent = events(rec, "openai.span")
    assert generation["usage"] == {"input_tokens": 3}
    assert handoff["from_agent"] == "triage" and handoff["to_agent"] == "support"
    assert handoff["parent"] == agent["span"] and agent["name"] == "triage"
    assert rec.step_index == 0


def test_local_mcp_function_and_error_privacy(sdk):
    t, p, rec = sdk
    hidden = secrets.token_hex(20)
    with t.trace(hidden):
        with t.function_span("lookup", input=hidden, output=hidden) as f:
            f.span_data.mcp_data = {"server": "docs", "headers": hidden}
        p.on_span_end(f)
        with t.function_span("fetch") as failed:
            failed.set_error({"message": hidden, "data": {"body": hidden}})
    first, second = events(rec, "tool.call")
    assert first["tool_source"] == "mcp:docs" and not first["is_error"]
    assert second["tool_source"] == "openai-agents" and second["is_error"]
    assert hidden not in rec.log_path.read_text()


def test_hosted_mcp_and_discovery(sdk):
    t, _, rec = sdk
    hidden = secrets.token_hex(18)
    with t.trace("hosted"):
        with t.mcp_tools_span(server="docs"):
            pass
        with t.response_span() as span:
            span.span_data.response = SimpleNamespace(
                id="fixture",
                output=[
                    {"type": "message", "text": hidden},
                    SimpleNamespace(
                        type="mcp_call",
                        server_label="docs",
                        name="find",
                        status="completed",
                        arguments=hidden,
                        output=hidden,
                    ),
                    {
                        "type": "mcp_call",
                        "server_label": "docs",
                        "name": "read",
                        "error": hidden,
                    },
                ],
            )
    first, second = events(rec, "tool.call")
    assert first["tool_name"] == "find" and not first["is_error"]
    assert second["is_error"] and second["tool_source"] == "mcp:docs"
    assert events(rec, "openai.span")[0]["kind"] == "mcp_tools"
    assert hidden not in rec.log_path.read_text()


def test_shutdown_interrupts_pending_and_preserves_caller(sdk):
    t, p, rec = sdk
    with t.trace("incomplete"), t.function_span("work"):
        p.force_flush()
        p.shutdown()
        p.shutdown()
    assert events(rec, "openai.span")[0]["state"] == "interrupted"
    assert not rec.closed and not events(rec, "tool.call")


def test_parallel_traces(sdk):
    t, _, rec = sdk

    def run(n):
        with t.trace("test"), t.function_span(f"tool{n}"):
            pass

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(run, range(12)))
    calls = events(rec, "tool.call")
    assert [c["step_index"] for c in calls] == list(range(1, 13))
    assert len({c["arguments"]["openai"]["trace"] for c in calls}) == 12


def test_runner_with_offline_model(sdk):
    import asyncio

    from agents import Agent, Model, ModelResponse, Runner, Usage, function_tool
    from openai.types.responses import (
        ResponseFunctionToolCall,
        ResponseOutputMessage,
        ResponseOutputText,
    )

    class Offline(Model):
        calls = 0

        async def get_response(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 1:
                item = ResponseFunctionToolCall(
                    name="lookup",
                    arguments="{}",
                    call_id="call_test",
                    type="function_call",
                )
            else:
                item = ResponseOutputMessage(
                    id="msg_test",
                    role="assistant",
                    status="completed",
                    type="message",
                    content=[
                        ResponseOutputText(
                            text="done", type="output_text", annotations=[]
                        )
                    ],
                )
            return ModelResponse(output=[item], usage=Usage(), response_id=None)

        async def stream_response(self, *args, **kwargs):
            raise AssertionError("unexpected streaming")

    @function_tool
    def lookup() -> str:
        return "private tool output"

    _, _, rec = sdk
    agent = Agent(name="support", model=Offline(), tools=[lookup])
    result = asyncio.run(Runner.run(agent, "offline input", max_turns=2))
    assert result.final_output == "done"
    assert events(rec, "tool.call")[0]["tool_name"] == "lookup"
    raw = rec.log_path.read_text()
    assert "private tool output" not in raw and "offline input" not in raw


def test_identifier_redaction_and_closed_recorder(sdk):
    t, _, rec = sdk
    credential = "sk" + "-" + secrets.token_hex(22)
    with t.trace("safety"), t.agent_span(credential):
        with t.function_span("tool") as span:
            span.span_data.mcp_data = {"server": credential}
    assert credential not in rec.log_path.read_text()
    rec.close()
    original = rec.log_path.read_bytes()
    with t.trace("late"), t.function_span("after close"):
        pass
    assert rec.log_path.read_bytes() == original
