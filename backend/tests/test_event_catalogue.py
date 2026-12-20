"""The event types the backend emits, the node picker's list and the docs
tables name the same set.

Three places list event types: the emit calls under backend/app, EVENT_GROUPS
in the Node-RED node package, and the "Event types" tables in
docs/automation.md. A type added or removed in one place and not the others
fails here.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
APP = REPO / "backend" / "app"
PICKER = REPO / "node-red" / "packages" / "node-red-intelfeed" / "nodes" / "intelfeed.html"
DOCS = REPO / "docs" / "automation.md"

EVENT_TYPE = r"[a-z_]+\.[a-z_0-9]+"

# The first argument after an optional session, up to the next comma or the
# closing parenthesis. A conditional ("a.b" if x else "c.d") holds two types.
_EMIT_CALL = re.compile(r"emit_event(?:_standalone)?\(\s*(?:db,\s*)?([^,)]*)")
_OUTBOX_ROW = re.compile(r"OutboxEvent\(\s*type=([^,)]*)")
_CORRELATION_TYPE = re.compile(r'event_type="([a-z_]+)"')


def _app_sources() -> dict[Path, str]:
    return {path: path.read_text() for path in APP.rglob("*.py")}


def _emitted_literals(sources: dict[Path, str]) -> set[str]:
    """Event types written as a literal where the event is emitted."""
    found: set[str] = set()
    for text in sources.values():
        for pattern in (_EMIT_CALL, _OUTBOX_ROW):
            for call in pattern.finditer(text):
                found.update(re.findall(rf'"({EVENT_TYPE})"', call.group(1)))
    # correlation.<type>: one per CorrelationEvent the code builds.
    correlation = sources[APP / "intelligence" / "correlation_events.py"]
    found.update(f"correlation.{name}" for name in _CORRELATION_TYPE.findall(correlation))
    return found


def _picker_types() -> set[str]:
    html = PICKER.read_text()
    start = html.index("var EVENT_GROUPS")
    return set(re.findall(rf'"({EVENT_TYPE})"', html[start : html.index("];", start)]))


def _documented_types() -> set[str]:
    text = DOCS.read_text()
    start = text.index("\n## Event types")
    section = text[start : text.index("\n## ", start + 1)]
    found: set[str] = set()
    for line in section.splitlines():
        if line.startswith("| `"):
            first_cell = line.split("|")[1]
            found.update(t for t in re.findall(r"`([^`]+)`", first_cell) if re.fullmatch(EVENT_TYPE, t))
    return found


def _named_in_app(event_type: str, sources: dict[Path, str]) -> bool:
    """True when the type appears as a string literal under backend/app.

    Some emitters take the type from a variable (an audit helper, a
    conditional), so the literal is not always inside the emit call.
    """
    if event_type.startswith("correlation."):
        needle = f'event_type="{event_type.split(".", 1)[1]}"'
    else:
        needle = f'"{event_type}"'
    return any(needle in text for text in sources.values())


def test_the_picker_and_the_docs_list_the_same_event_types():
    picker, documented = _picker_types(), _documented_types()
    assert picker - documented == set(), "in the node picker, missing from docs/automation.md"
    assert documented - picker == set(), "in docs/automation.md, missing from the node picker"


def test_every_emitted_type_is_in_the_picker():
    emitted = _emitted_literals(_app_sources())
    assert len(emitted) > 100, "the scan found too few emit calls to be trusted"
    assert emitted - _picker_types() == set(), "emitted by the backend, missing from the node picker"


def test_every_type_in_the_picker_is_emitted():
    sources = _app_sources()
    missing = {t for t in _picker_types() if not _named_in_app(t, sources)}
    assert missing == set(), "in the node picker, emitted nowhere in backend/app"
