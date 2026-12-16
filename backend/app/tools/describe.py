"""A staged copilot write as one plain-English sentence, for its confirm card.

"Tag article 'LockBit returns' with 'ransomware'" is what the analyst reads
and agrees to; the exact tool call stays one click away on the card. Records
are named from ``name_targets`` (what each id really points at), never from
anything the model wrote, so a planted instruction that swaps an id still
shows up as the wrong name.

The everyday writes (``DEFAULT_COPILOT_WRITE_TOOLS``) and the ones that are
hardest to read from their arguments (merges, links, reclassifications) have
their own sentence. Every other write gets a general one built from its verb,
the records it names and its main fields.
"""

from __future__ import annotations

import json
from collections.abc import Callable

_MAX_TEXT = 80

# What name_targets() (app/tools/gate.py) gives an id that matches no record.
NOT_FOUND = "not found"


def _clip(value: object, limit: int = _MAX_TEXT) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _quote(value: object) -> str:
    return f"'{_clip(value)}'"


def _words(slug: object) -> str:
    return str(slug or "").replace("_", " ").strip()


class _Call:
    """One staged call's arguments, with the records its ids name."""

    def __init__(self, args: dict, targets: dict[str, list[str]]):
        self.args = args or {}
        self.targets = targets or {}

    def has(self, key: str) -> bool:
        return self.args.get(key) not in (None, "", [])

    def ref(self, key: str, fallback: str = "a record") -> str:
        """The record an argument names: "article 'Title'", or the raw id when it names nothing known."""
        names = self.targets.get(key)
        value = self.args.get(key)
        if names:
            ids = value if isinstance(value, list) else [value]
            named = [
                f"record {i} (no name found)" if name == NOT_FOUND else _article(name)
                for name, i in zip(names, ids, strict=False)
            ]
            return _join(named)
        if value in (None, "", []):
            return fallback
        if isinstance(value, list):
            return _join([f"record {v}" for v in value])
        return f"record {value}"

    def text(self, key: str) -> str:
        return _quote(self.args.get(key))


def _article(label: str) -> str:
    """Name an entry the way the reader does: an article."""
    return "article" + label[len("entry") :] if label.startswith("entry ") else label


def _join(items: list[str]) -> str:
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _entity(c: _Call, key: str = "entity_id", type_key: str = "entity_type") -> str:
    if c.targets.get(key):
        return c.ref(key)
    kind = _words(c.args.get(type_key)) or "record"
    return f"{kind} {c.args.get(key)}" if c.has(key) else kind


def _note(c: _Call) -> str:
    return f": {c.text('content')}" if c.has("content") else ""


# ---------------------------------------------------------------- per tool


def _create_note(c: _Call) -> str:
    return f"Add a note to {c.ref('entry_id', 'the article')}{_note(c)}"


def _create_entity_note(c: _Call) -> str:
    return f"Add a note to {_entity(c)}{_note(c)}"


def _add_tag(c: _Call) -> str:
    return f"Tag {c.ref('entry_id', 'the article')} with {c.text('tag_name')}"


def _star(c: _Call) -> str:
    verb = "Unstar" if c.args.get("starred") is False else "Star"
    return f"{verb} {c.ref('entry_id', 'the article')}"


def _bookmark(c: _Call) -> str:
    entry = c.ref("entry_id", "the article")
    return f"Remove the bookmark from {entry}" if c.args.get("bookmarked") is False else f"Bookmark {entry}"


def _mark_read(c: _Call) -> str:
    state = "unread" if c.args.get("read") is False else "read"
    return f"Mark {c.ref('entry_id', 'the article')} as {state}"


def _watch(c: _Call) -> str:
    entity = _entity(c)
    mode = c.args.get("mode")
    if mode == "mute":
        return f"Mute {entity}, so its articles rank lower for you"
    if mode == "stack":
        return f"Add {entity} to your stack"
    boost = c.args.get("boost")
    return f"Watch {entity}" + (f", raising its articles by {boost}" if boost not in (None, "") else "")


def _unwatch(c: _Call) -> str:
    return f"Stop watching {_entity(c)}"


def _create_campaign(c: _Call) -> str:
    extras = [_words(c.args.get("status")), c.args.get("tlp_marking")]
    extra = ", ".join(str(e) for e in extras if e)
    return f"Create a campaign named {c.text('name')}" + (f" ({extra})" if extra else "")


def _add_to_campaign(c: _Call) -> str:
    what = c.ref("entry_id") if c.has("entry_id") else _entity(c)
    role = f" as {_words(c.args.get('role'))}" if c.has("role") else ""
    return f"Add {what} to {c.ref('campaign_id', 'the campaign')}{role}"


def _remove_from_campaign(c: _Call) -> str:
    what = c.ref("entry_id") if c.has("entry_id") else _entity(c)
    return f"Remove {what} from {c.ref('campaign_id', 'the campaign')}"


def _saved_search(c: _Call) -> str:
    return f"Save the search {c.text('query')} as {c.text('name')}"


def _delete_entity(c: _Call) -> str:
    if c.targets.get("entity_id"):
        return f"Delete {c.ref('entity_id')}"
    name = f" {c.text('name')}" if c.has("name") else ""
    return f"Delete {_words(c.args.get('entity_type')) or 'record'}{name}"


def _merge_entities(c: _Call) -> str:
    return f"Merge {c.ref('merge', 'the duplicates')} into {c.ref('keeper', 'the kept record')}"


def _merge_pair(c: _Call) -> str:
    preview = " (preview only, nothing changes)" if c.args.get("mode") == "shadow" else ""
    return f"Merge {c.ref('source_id')} into {c.ref('target_id')}{preview}"


def _link(c: _Call) -> str:
    source = _entity(c, "source_id", "source_type")
    target = _entity(c, "target_id", "target_type")
    rel = _words(c.args.get("relationship_type")) or "related to"
    confidence = f" ({c.args['confidence']})" if c.has("confidence") else ""
    return f"Record that {source} {rel} {target}{confidence}"


def _reclassify(c: _Call) -> str:
    source = _entity(c, "source_id", "source_type") if c.has("source_id") else c.text("source_name")
    target_type = _words(c.args.get("target_type")) or "another type"
    preview = " (preview only, nothing changes)" if c.args.get("mode") == "shadow" else ""
    return f"Reclassify {source} as a {target_type}{preview}"


def _rule_status(c: _Call) -> str:
    return f"Set {c.ref('rule_id', 'the detection rule')} to {_words(c.args.get('status'))}"


def _bulk_entries(c: _Call) -> str:
    ids = c.args.get("entry_ids") or []
    count = len(ids) if isinstance(ids, list) else 1
    what = f"{count} {'article' if count == 1 else 'articles'}"
    template = {
        "bookmark": "Bookmark {}",
        "unbookmark": "Remove the bookmark from {}",
        "read": "Mark {} as read",
        "unread": "Mark {} as unread",
        "star": "Star {}",
        "unstar": "Unstar {}",
        "hide": "Hide {}",
    }.get(str(c.args.get("action")), f"{_words(c.args.get('action')).capitalize() or 'Change'} {{}}")
    return template.format(what)


_DESCRIBERS: dict[str, Callable[[_Call], str]] = {
    "create_note": _create_note,
    "create_entity_note": _create_entity_note,
    "add_tag": _add_tag,
    "star_entry": _star,
    "bookmark_entry": _bookmark,
    "mark_entry_read": _mark_read,
    "watch_entity": _watch,
    "unwatch_entity": _unwatch,
    "create_campaign": _create_campaign,
    "add_to_campaign": _add_to_campaign,
    "remove_from_campaign": _remove_from_campaign,
    "create_saved_search": _saved_search,
    "delete_entity": _delete_entity,
    "merge_entities": _merge_entities,
    "merge_threat_actors": _merge_pair,
    "merge_malware": _merge_pair,
    "merge_tools": _merge_pair,
    "merge_vendors": _merge_pair,
    "merge_products": _merge_pair,
    "link_entities": _link,
    "reclassify_entity": _reclassify,
    "set_detection_rule_status": _rule_status,
    "bulk_entry_action": _bulk_entries,
}

# Fields worth naming in the general sentence, in this order.
_KEY_FIELDS = ("name", "title", "query", "status", "severity", "rule_type", "url", "action", "value")
_SKIP = {"confirmation_token", "content", "description", "rule_content", "reasoning", "updates"}


def _general(tool_name: str, c: _Call) -> str:
    """Any other write: "Delete detection rule 'X'", "Update campaign 'Y': status active"."""
    verb, _, rest = tool_name.partition("_")
    verb = verb.capitalize()
    named = [c.ref(k) for k in c.targets]
    if named:
        head = f"{verb} {_join(named)}"
    else:
        head = f"{verb} {_words(rest)}".strip()
    fields = [
        f"{_words(k)} {_quote(c.args[k])}" for k in _KEY_FIELDS if c.has(k) and k not in c.targets and k not in _SKIP
    ]
    if verb == "Update" and isinstance(c.args.get("updates"), dict):
        fields += [f"{_words(k)} {_quote(v)}" for k, v in list(c.args["updates"].items())[:4]]
    elif verb == "Update":
        fields += [
            f"{_words(k)} {_quote(v)}"
            for k, v in c.args.items()
            if k not in c.targets and k not in _KEY_FIELDS and k not in _SKIP and not k.endswith("_id")
        ][:4]
    return head + (f": {', '.join(fields[:4])}" if fields else "")


def plain_description(tool_name: str, args: dict, targets: dict[str, list[str]] | None = None) -> str:
    """The sentence a confirm card leads with. ``targets`` is ``name_targets``' output: one name per id."""
    call = _Call(args or {}, targets or {})
    describer = _DESCRIBERS.get(tool_name)
    try:
        sentence = describer(call) if describer else _general(tool_name, call)
    except Exception:  # an odd argument shape still gets a card
        sentence = _general(tool_name, call)
    return sentence.rstrip(".") + "."
