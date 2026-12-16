"""Confirm-card sentences (app.tools.describe): plain English, records named from their ids."""

import uuid

import pytest

from app.tools.describe import plain_description

ENTRY = "11111111-1111-1111-1111-111111111111"
ACTOR = "22222222-2222-2222-2222-222222222222"
CAMPAIGN = "33333333-3333-3333-3333-333333333333"


@pytest.mark.parametrize(
    ("tool", "args", "targets", "expected"),
    [
        (
            "add_tag",
            {"entry_id": ENTRY, "tag_name": "ransomware"},
            {"entry_id": ["entry 'LockBit returns'"]},
            "Tag article 'LockBit returns' with 'ransomware'.",
        ),
        (
            "create_note",
            {"entry_id": ENTRY, "content": "Check   the\nIOCs"},
            {"entry_id": ["entry 'X'"]},
            "Add a note to article 'X': 'Check the IOCs'.",
        ),
        ("star_entry", {"entry_id": ENTRY, "starred": False}, {"entry_id": ["entry 'X'"]}, "Unstar article 'X'."),
        (
            "bookmark_entry",
            {"entry_id": ENTRY, "bookmarked": False},
            {"entry_id": ["entry 'X'"]},
            "Remove the bookmark from article 'X'.",
        ),
        ("mark_entry_read", {"entry_id": ENTRY}, {"entry_id": ["entry 'X'"]}, "Mark article 'X' as read."),
        (
            "watch_entity",
            {"entity_type": "threat_actor", "entity_id": ACTOR, "mode": "watch"},
            {"entity_id": ["threat actor 'APT29'"]},
            "Watch threat actor 'APT29'.",
        ),
        (
            "watch_entity",
            {"entity_type": "vendor", "entity_id": ACTOR, "mode": "stack"},
            {"entity_id": ["vendor 'Fortinet'"]},
            "Add vendor 'Fortinet' to your stack.",
        ),
        (
            "create_campaign",
            {"name": "Lantern", "status": "active", "tlp_marking": "TLP:AMBER"},
            {},
            "Create a campaign named 'Lantern' (active, TLP:AMBER).",
        ),
        (
            "add_to_campaign",
            {"campaign_id": CAMPAIGN, "entity_type": "threat_actor", "entity_id": ACTOR},
            {"campaign_id": ["campaign 'Lantern'"], "entity_id": ["threat actor 'APT29'"]},
            "Add threat actor 'APT29' to campaign 'Lantern'.",
        ),
        (
            "create_saved_search",
            {"name": "Qilin", "query": "actor:Qilin"},
            {},
            "Save the search 'actor:Qilin' as 'Qilin'.",
        ),
        (
            "merge_entities",
            {"entity_type": "threat_actor", "keeper": ACTOR, "merge": [ENTRY, CAMPAIGN]},
            {"keeper": ["threat actor 'APT29'"], "merge": ["threat actor 'Cozy Bear'", "threat actor 'NOBELIUM'"]},
            "Merge threat actor 'Cozy Bear' and threat actor 'NOBELIUM' into threat actor 'APT29'.",
        ),
        (
            "link_entities",
            {
                "source_type": "threat_actor",
                "source_id": ACTOR,
                "target_type": "malware",
                "target_id": ENTRY,
                "relationship_type": "uses",
                "confidence": "probable",
            },
            {"source_id": ["threat actor 'APT29'"], "target_id": ["malware family 'WellMess'"]},
            "Record that threat actor 'APT29' uses malware family 'WellMess' (probable).",
        ),
        (
            "delete_entity",
            {"entity_type": "detection_rule", "entity_id": ACTOR},
            {"entity_id": ["detection rule 'Suspicious LSASS'"]},
            "Delete detection rule 'Suspicious LSASS'.",
        ),
        (
            "update_campaign",
            {"campaign_id": CAMPAIGN, "status": "closed"},
            {"campaign_id": ["campaign 'Lantern'"]},
            "Update campaign 'Lantern': status 'closed'.",
        ),
        ("bulk_entry_action", {"entry_ids": [ENTRY, ACTOR], "action": "read"}, {}, "Mark 2 articles as read."),
    ],
)
def test_sentences(tool, args, targets, expected):
    assert plain_description(tool, args, targets) == expected


def test_an_id_that_names_nothing_says_so():
    out = plain_description("add_tag", {"entry_id": ENTRY, "tag_name": "x"}, {"entry_id": ["not found"]})
    assert out == f"Tag record {ENTRY} (no name found) with 'x'."


def test_a_write_with_no_sentence_of_its_own_still_reads():
    out = plain_description("create_glossary_term", {"name": "Living off the land", "definition": "…"}, {})
    assert out == "Create glossary term: name 'Living off the land'."


def test_a_title_with_a_comma_stays_one_name():
    out = plain_description(
        "add_tag", {"entry_id": ENTRY, "tag_name": "ransomware"}, {"entry_id": ["entry 'Ivanti, Fortinet patch'"]}
    )
    assert out == "Tag article 'Ivanti, Fortinet patch' with 'ransomware'."


async def test_every_id_is_listed_even_past_the_lookup_limit(db_session):
    from app.tools.gate import _MAX_LABELED_IDS, name_targets

    ids = [str(uuid.uuid4()) for _ in range(_MAX_LABELED_IDS + 3)]
    names = (await name_targets(db_session, {"merge": ids}))["merge"]
    assert len(names) == len(ids)
    assert names[:_MAX_LABELED_IDS] == ["not found"] * _MAX_LABELED_IDS
    assert names[-1] == f"record {ids[-1]}"
