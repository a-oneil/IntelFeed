"""The telemetry stored for an extracted TTP."""

import pytest

from app.intelligence.ttp import _telemetry_value


@pytest.mark.parametrize("raw", ["none", "None", " none ", "", None])
def test_unclear_telemetry_is_not_stored(raw):
    assert _telemetry_value(raw) is None


def test_a_source_is_stored_as_given():
    assert _telemetry_value(" identity ") == "identity"


def test_the_analysis_schema_has_no_empty_enum_value():
    """Gemini rejects "" in an enum, which failed every analysis on agy."""
    from app.ai.prompts.defaults import SYSTEM_TASKS

    def enums(node):
        if isinstance(node, dict):
            if isinstance(node.get("enum"), list):
                yield node["enum"]
            for v in node.values():
                yield from enums(v)
        elif isinstance(node, list):
            for v in node:
                yield from enums(v)

    for task in SYSTEM_TASKS:
        for values in enums(task.get("output_schema") or {}):
            assert "" not in values, task.get("name")
