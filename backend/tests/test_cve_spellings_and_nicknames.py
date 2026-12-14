"""CVE ids in any spelling, and vulnerability nicknames as CVE aliases.

- An id written with a typographic dash, in lower case, with spaces or
  underscores, or as the SANS ISC ``%%cve:…%%`` macro is extracted, stored and
  linked under its canonical spelling.
- A nickname ("NemesIIS") becomes a CVE alias only when enough different feeds
  tie it to the id and it is not a product or another entity; once it is an
  alias, an article that writes only the name links to the CVE.
"""

import uuid

import pytest
from sqlalchemy import select

import app.intelligence.autolinker as autolinker_mod
from app.intelligence.autolinker import EntityVocabulary, autolink_entry, scan_text
from app.intelligence.cve import extract_cve_ids
from app.intelligence.cve_ids import canonicalize_cve_text, normalize_cve_id
from app.intelligence.cve_nicknames import cve_nicknames, learn_cve_nicknames, nickname_pairs
from app.intelligence.relevance_filter import score_relevance
from app.models.cve import CVE, EntryCVE
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.product import Product

NEMESIIS = "CVE-2026-142748"


@pytest.mark.parametrize(
    "text",
    [
        "aka CVE-2026–142748.",  # en dash
        "CVE‑2026‑142748",  # non-breaking hyphens
        "see cve-2026-142748.yaml",
        "NemesIIS (CVE 2026 142748)",
        "rule cve_2026_142748",
        "%%cve:2026-142748%%",
    ],
)
def test_every_spelling_extracts_the_canonical_id(text):
    assert extract_cve_ids(text) == [NEMESIIS]


def test_spellings_that_are_not_ids_are_left_alone():
    assert extract_cve_ids("CVE 2025 2026 trends") == []  # two years, not an id
    assert extract_cve_ids("recve-2026-142748") == []
    assert canonicalize_cve_text("no ids here") == "no ids here"


def test_normalize_cve_id():
    assert normalize_cve_id(" cve-2026–142748 ") == NEMESIIS
    assert normalize_cve_id("CVE-2026-1") is None
    assert normalize_cve_id("about CVE-2026-142748") is None
    assert normalize_cve_id(None) is None


def test_relevance_counts_an_id_written_with_an_en_dash():
    plain = score_relevance("Notes", "", "Details on the release.")
    assert score_relevance("Notes", "", "Details on CVE-2026–142748.") > plain


@pytest.mark.parametrize(
    "text",
    [
        "A critical vulnerability dubbed NemesIIS (CVE-2026-142748) in Microsoft IIS",
        "It’s labelled NemesIIS, aka CVE-2026–142748. It allows remote code execution",
        "NemesIIS, tracked as CVE-2026-142748, is a pre-authentication RCE flaw",
        "CVE-2026-142748 (NemesIIS): Frequently Asked Questions",
        "NemesIIS RCE (CVE-2026-142748) Exploited in IIS and ASP.NET",
        "The vulnerability, dubbed NemesIIS, has a CVSSv3.1 score of 9.8. CVE-2026-142748 was patched",
    ],
)
def test_nickname_pairings_found(text):
    assert nickname_pairs(text) == {(NEMESIIS, "NemesIIS")}


@pytest.mark.parametrize(
    "text",
    [
        "a new malware dubbed FooStealer exploits CVE-2026-33333 in the wild",  # names the malware
        "CVE-2026-55555 (CVSS 9.8) and CVE-2026-55556 (Critical)",
        "a flaw called Remote Code Execution in CVE-2026-1234",
        "The flaw, tracked as CVE-2026-44444, was patched",
        "the bug dubbed Hidden affects CVE-2026-44444",  # an ordinary word
    ],
)
def test_no_nickname_where_none_is_given(text):
    assert nickname_pairs(text) == set()


def test_multiword_and_plain_names_need_a_cue():
    assert nickname_pairs("CVE-2022-0847 (aka Dirty Pipe)") == {("CVE-2022-0847", "Dirty Pipe")}
    assert nickname_pairs("the bug known as Heartbleed (CVE-2014-0160)") == {("CVE-2014-0160", "Heartbleed")}
    assert nickname_pairs("Heartbleed (CVE-2014-0160)") == set()


def test_cve_nicknames_skips_advisory_ids():
    aliases = ["GHSA-6xhq-wvww-6xfg", "BIT-golang-2024-24790", "NemesIIS", "Dirty Pipe", "RHSA-2024:1234"]
    assert cve_nicknames(aliases) == ["NemesIIS", "Dirty Pipe"]


def _vocab_with_nickname(monkeypatch, cve_uuid=None) -> uuid.UUID:
    cve_uuid = cve_uuid or uuid.uuid4()
    vocab = EntityVocabulary()
    vocab.build_from_entities([], [], cve_nicknames=[(cve_uuid, NEMESIIS, ["NemesIIS", "Hidden"])])
    monkeypatch.setattr(autolinker_mod, "_vocabulary", vocab)
    return cve_uuid


def test_scan_links_a_nickname_to_its_cve(monkeypatch):
    _vocab_with_nickname(monkeypatch)
    # Repeated more often than the ambiguous-name cap: a nickname is exempt.
    text = "Patching NemesIIS is not enough. NemesIIS again. NemesIIS and NemesIIS. NemesIIS."
    matches = scan_text(text)
    assert [(m["entity_type"], m["lookup_key"], m["surface_forms"]) for m in matches] == [
        ("cve", NEMESIIS, ["NemesIIS"])
    ]


def test_scan_merges_nickname_and_id_into_one_match(monkeypatch):
    _vocab_with_nickname(monkeypatch)
    matches = scan_text([(0, "CVE-2026-142748 exploited"), (1, "NemesIIS is a flaw in IIS.")])
    cve = [m for m in matches if m["entity_type"] == "cve"]
    assert len(cve) == 1
    assert cve[0]["paragraph_indices"] == [0, 1] and cve[0]["confidence"] == "high"


def test_a_dictionary_word_nickname_never_matches(monkeypatch):
    _vocab_with_nickname(monkeypatch)
    assert scan_text("The Hidden flaw was found.") == []


async def _feed(db, mode="full") -> Feed:
    feed = Feed(
        title=f"Feed {uuid.uuid4().hex[:6]}",
        url=f"https://feed.example/{uuid.uuid4()}",
        feed_type="rss",
        intel_extraction_mode=mode,
    )
    db.add(feed)
    await db.flush()
    return feed


async def _entry(db, feed, title, text) -> Entry:
    entry = Entry(feed_id=feed.id, title=title, guid=str(uuid.uuid4()), url="https://x.example", content_text=text)
    db.add(entry)
    await db.flush()
    return entry


@pytest.mark.asyncio
async def test_autolink_stores_an_en_dash_id_under_the_canonical_row(db_session, monkeypatch):
    async def _noop(_db):
        return None

    monkeypatch.setattr(autolinker_mod, "_ensure_vocabulary", _noop)
    monkeypatch.setattr(autolinker_mod, "_vocabulary", EntityVocabulary(built=True))
    entry = await _entry(db_session, await _feed(db_session), "NemesIIS", "aka CVE-2026–142748 in IIS.")
    await autolink_entry(db_session, entry.id, entry.content_text, entry.title, "")
    linked = (
        (
            await db_session.execute(
                select(CVE.cve_id).join(EntryCVE, EntryCVE.cve_id == CVE.id).where(EntryCVE.entry_id == entry.id)
            )
        )
        .scalars()
        .all()
    )
    assert linked == [NEMESIIS]


async def _sightings(db, cve: CVE, sentence: str, feeds: int) -> None:
    for _ in range(feeds):
        entry = await _entry(db, await _feed(db), "Report", sentence)
        db.add(EntryCVE(entry_id=entry.id, cve_id=cve.id))
    await db.flush()


@pytest.mark.asyncio
async def test_learner_adds_a_nickname_three_feeds_agree_on(db_session):
    cve = CVE(cve_id=NEMESIIS, description="Code injection in .NET Framework.", aliases=["GHSA-aaaa-bbbb-cccc"])
    db_session.add(cve)
    await db_session.flush()
    await _sightings(db_session, cve, "A flaw dubbed NemesIIS (CVE-2026-142748) in IIS.", feeds=3)

    dry = await learn_cve_nicknames(db_session, min_feeds=3, dry_run=True)
    assert dry["added"] == [[NEMESIIS, "NemesIIS", 3]] and cve.aliases == ["GHSA-aaaa-bbbb-cccc"]

    stats = await learn_cve_nicknames(db_session, min_feeds=3)
    assert stats["promoted"] == 1
    assert cve.aliases == ["GHSA-aaaa-bbbb-cccc", "NemesIIS"]
    # Already an alias: a second run adds nothing.
    assert (await learn_cve_nicknames(db_session, min_feeds=3))["promoted"] == 0


@pytest.mark.asyncio
async def test_learner_skips_a_name_another_cve_already_has(db_session):
    owner = CVE(cve_id="CVE-2026-0002", aliases=["nemesiis"])
    cve = CVE(cve_id=NEMESIIS)
    db_session.add_all([owner, cve])
    await db_session.flush()
    await _sightings(db_session, cve, "A flaw dubbed NemesIIS (CVE-2026-142748) in IIS.", feeds=3)

    assert (await learn_cve_nicknames(db_session, min_feeds=3))["promoted"] == 0
    assert cve.aliases in (None, [])


@pytest.mark.asyncio
async def test_learner_needs_enough_feeds_and_rejects_products(db_session):
    few = CVE(cve_id="CVE-2026-20001")
    product_cve = CVE(cve_id="CVE-2026-20002")
    own_product = CVE(cve_id="CVE-2026-20003", description="Path traversal in AcmeGate before 4.2.")
    db_session.add_all([few, product_cve, own_product, Product(name="FortiWeb")])
    await db_session.flush()
    await _sightings(db_session, few, "A flaw dubbed TwoFeedBug (CVE-2026-20001).", feeds=2)
    await _sightings(db_session, product_cve, "Fortinet patched FortiWeb (CVE-2026-20002) today.", feeds=3)
    await _sightings(db_session, own_product, "Acme fixed AcmeGate (CVE-2026-20003) today.", feeds=3)

    stats = await learn_cve_nicknames(db_session, min_feeds=3)
    assert stats["promoted"] == 0
    assert few.aliases in ([], None) and product_cve.aliases in ([], None) and own_product.aliases in ([], None)


def test_a_nickname_matches_in_any_letter_case(monkeypatch):
    _vocab_with_nickname(monkeypatch)
    for title in ("nemesIIS", "NEMESIIS exploited", "Patching nemesiis"):
        assert [m["lookup_key"] for m in scan_text(title)] == [NEMESIIS], title


@pytest.mark.asyncio
async def test_removing_a_nickname_unlinks_name_only_entries_and_blocks_relearning(db_session, monkeypatch):
    from app.intelligence import entity_resolution
    from app.intelligence.cve_nicknames import apply_cve_alias_edit

    async def _no_fp_sync(_db, **_kw):
        return None

    monkeypatch.setattr(entity_resolution, "sync_fp_names", _no_fp_sync)
    cve = CVE(cve_id=NEMESIIS, aliases=["GHSA-aaaa-bbbb-cccc", "NemesIIS"])
    db_session.add(cve)
    await db_session.flush()
    feed = await _feed(db_session)
    name_only = await _entry(db_session, feed, "Patching NemesIIS", "NemesIIS is not fixed by the patch.")
    with_id = await _entry(db_session, feed, "NemesIIS", "NemesIIS, aka CVE-2026–142748.")
    db_session.add_all([EntryCVE(entry_id=name_only.id, cve_id=cve.id), EntryCVE(entry_id=with_id.id, cve_id=cve.id)])
    await db_session.flush()

    result = await apply_cve_alias_edit(db_session, cve, ["GHSA-aaaa-bbbb-cccc"], can_lift_blocks=False)
    assert result == {"added": [], "removed": ["NemesIIS"], "unlinked": 1}
    left = (await db_session.execute(select(EntryCVE.entry_id).where(EntryCVE.cve_id == cve.id))).scalars().all()
    assert left == [with_id.id]
    assert await entity_resolution.is_name_denied(db_session, "cve", "NemesIIS") is not None


@pytest.mark.asyncio
async def test_a_removed_nickname_can_be_added_to_another_cve(db_session, monkeypatch):
    from app.intelligence import entity_resolution
    from app.intelligence.cve_nicknames import apply_cve_alias_edit

    fp_removed: list[str] = []

    async def _fp_sync(_db, *, add=None, remove=None):
        fp_removed.extend(remove or [])

    monkeypatch.setattr(entity_resolution, "sync_fp_names", _fp_sync)
    wrong = CVE(cve_id="CVE-2026-0001", aliases=["NemesIIS"])
    right = CVE(cve_id=NEMESIIS, aliases=[])
    db_session.add_all([wrong, right])
    await db_session.flush()

    await apply_cve_alias_edit(db_session, wrong, [], can_lift_blocks=False)
    assert await entity_resolution.is_name_denied(db_session, "cve", "NemesIIS") is not None

    # Anyone can block a name; only an admin's edit unblocks it.
    await apply_cve_alias_edit(db_session, right, ["NemesIIS"], can_lift_blocks=False)
    assert await entity_resolution.is_name_denied(db_session, "cve", "NemesIIS") is not None
    assert fp_removed == []
    right.aliases = []

    result = await apply_cve_alias_edit(db_session, right, ["NemesIIS"], can_lift_blocks=True)
    assert result["added"] == ["NemesIIS"]
    assert await entity_resolution.is_name_denied(db_session, "cve", "NemesIIS") is None
    assert fp_removed == ["NemesIIS"]


@pytest.mark.asyncio
async def test_cve_aliases_are_editable_and_shown_names_first(client, db_session, auth_headers, monkeypatch):
    queued = []
    monkeypatch.setattr("app.api.entity_profiles.dispatch_entity_backlink", lambda t, i: queued.append((t, i)))

    async def _no_index(*_a, **_kw):
        return None

    monkeypatch.setattr("app.services.entity_indexer.index_single_entity", _no_index)
    cve = CVE(cve_id="CVE-2026-30001", aliases=["GHSA-aaaa-bbbb-cccc"])
    db_session.add(cve)
    await db_session.commit()

    resp = await client.put(
        f"/api/entities/cves/{cve.id}",
        json={"aliases": ["GHSA-aaaa-bbbb-cccc", "TestBleed"]},
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["aliases"] == ["GHSA-aaaa-bbbb-cccc", "TestBleed"]
    assert queued == [("cve", str(cve.id))]

    from app.intelligence.correlation import _serialize_entity

    await db_session.refresh(cve)
    assert _serialize_entity("cve", cve)["aliases"] == ["TestBleed", "GHSA-aaaa-bbbb-cccc"]
