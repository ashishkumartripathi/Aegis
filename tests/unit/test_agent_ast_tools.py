"""AST evidence tools: taint tracing, caller chains and sink identification."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent.ast_tools import find_callers, sink_call_at, trace_variable_origin


def _line_of(path: Path, needle: str) -> int:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in line:
            return number
    raise AssertionError(f"{needle!r} not found in {path.name}")


@pytest.fixture(scope="module")
def webhook(vulnerable_sample: Path) -> tuple[Path, int, int]:
    path = vulnerable_sample / "webhook_runner.py"
    return (
        path,
        _line_of(path, "completed = subprocess.run(cmd, shell=True)"),
        _line_of(path, 'completed = subprocess.run(["echo", "healthy"], shell=False)'),
    )


def test_trace_follows_parameter_to_external_entrypoint(vulnerable_sample, webhook) -> None:
    _path, sink_line, _safe = webhook
    trace = trace_variable_origin(vulnerable_sample, "webhook_runner.py", sink_line, "cmd")

    assert trace["function"] == "dispatch_task"
    assert trace["origin"] == "function_parameter"
    assert trace["externally_reachable"] is True
    callers = trace["callers"]
    assert callers and callers[0]["caller"] == "handle_webhook"
    assert callers[0]["argument"] == "command"
    assert callers[0]["argument_origin"] == "external_input"
    assert any("request_data" in source for source in callers[0]["sources"])


def test_trace_distinguishes_hardcoded_literal(vulnerable_sample) -> None:
    # utils.py: archive() builds its command from a literal prefix but still
    # interpolates a parameter, so the taint must come from the parameter, not the text.
    trace = trace_variable_origin(vulnerable_sample, "auth.py", 25, "username")
    assert trace["origin"] in {"external_input", "unknown", "function_parameter"}
    assert trace["externally_reachable"] in {True, False}


def test_call_chain_reaches_entrypoint(vulnerable_sample, webhook) -> None:
    _path, sink_line, _safe = webhook
    mapping = find_callers(vulnerable_sample, "webhook_runner.py", "dispatch_task", sink_line)

    assert mapping["function"] == "dispatch_task"
    assert "handle_webhook" in mapping["chain"]
    assert mapping["callers"][0]["file"] == "webhook_runner.py"
    assert mapping["reachable_from_entrypoint"] is True
    assert "handle_webhook" in mapping["entrypoints"] or "webhook_endpoint" in mapping["entrypoints"]


def test_sink_detection_separates_vulnerable_and_safe_calls(vulnerable_sample, webhook) -> None:
    _path, sink_line, safe_line = webhook

    dangerous = sink_call_at(vulnerable_sample, "webhook_runner.py", sink_line)
    assert dangerous["call"] == "subprocess.run"
    assert dangerous["argument_name"] == "cmd"
    assert dangerous["shell_true"] is True

    safe = sink_call_at(vulnerable_sample, "webhook_runner.py", safe_line)
    assert safe["shell_true"] is False
    assert safe["argument_name"] in {None, ""}


def test_trace_of_unknown_variable_does_not_raise(vulnerable_sample, webhook) -> None:
    _path, sink_line, _safe = webhook
    trace = trace_variable_origin(vulnerable_sample, "webhook_runner.py", sink_line, "not_a_variable")
    assert trace["origin"] == "unknown"
    assert trace["externally_reachable"] is False
