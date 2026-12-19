"""Vulnerability nicknames ("NemesIIS", "Log4Shell") as CVE aliases.

A CVE's ``aliases`` column holds two kinds of value: other advisories' ids for
the same record (GHSA-…, PYSEC-…, written by enrichment) and the names people
call the bug. Only the names go into the autolinker's vocabulary, so an
article that says "NemesIIS" and never writes the id still links to the CVE.

Names are learned from the articles themselves. A sentence that ties a name to
an id ("dubbed NemesIIS (CVE-2026-142748)", "CVE-2026-142748 (NemesIIS)",
"NemesIIS, tracked as CVE-2026-142748") is one sighting; a name becomes an
alias once enough different feeds have written the same pairing and nothing
says it is a product, a vendor or another entity. One article never creates a
nickname.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.cve_ids import canonicalize_cve_text

logger = logging.getLogger(__name__)

# Other advisories' ids: letters, then hyphen- or colon-separated groups with a
# digit somewhere ("GHSA-6xhq-wvww-6xfg", "BIT-golang-2024-24790", "RHSA-2024:1234").
_ADVISORY_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-:][A-Za-z0-9]+)+$")

NICKNAME_MIN_LEN = 5
NICKNAME_MAX_LEN = 40
# How far back sightings count, and how much of each article is read (a
# nickname is introduced near the top).
LEARN_WINDOW_DAYS = 14
SCAN_CHARS = 20000
# A name tied to more CVEs than this in the window is a product or a family of
# bugs written next to each of its ids, not one vulnerability's nickname.
MAX_CVES_PER_NAME = 3


def is_advisory_id(alias: str) -> bool:
    if not _ADVISORY_ID_RE.match(alias or ""):
        return False
    # A GHSA id can come out all letters; every other scheme carries a number.
    return alias.upper().startswith("GHSA-") or any(c.isdigit() for c in alias)


def cve_nicknames(aliases: list[str] | None) -> list[str]:
    """The aliases that are names rather than other advisories' ids."""
    return [a for a in aliases or [] if a and not is_advisory_id(a) and len(a) >= NICKNAME_MIN_LEN]


# ── Finding "name ↔ id" pairings in text ──────────────────────────────

_C = r"CVE-\d{4}-\d{4,7}"
_TOKEN = r"[A-Za-z][A-Za-z0-9]{3,29}"
_NAME = rf"{_TOKEN}(?: [A-Z0-9][A-Za-z0-9]{{0,19}}){{0,2}}"
_OPENQ = "[\"'“‘]?"
_CLOSEQ = "[\"'”’]?"
_SAID_AS = r"aka|a\.k\.a\.|also known as|known as|dubbed|nicknamed|named|called"

# "NemesIIS (CVE-…)", "NemesIIS RCE (CVE-…)", "NemesIIS (tracked as CVE-…)"
_NAME_THEN_PAREN_ID = re.compile(
    rf"(?<![\w-])({_TOKEN})(?: (?:RCE|LPE|vulnerability|vulnerabilities|flaw|bug|exploit|zero-day|attack))?[:,]?"
    rf" \((?:(?:tracked as|aka|a\.k\.a\.|also known as|assigned) )?({_C})\)"
)
# "CVE-… (NemesIIS)", "CVE-… (aka Dirty Pipe)"
_ID_THEN_PAREN_NAME = re.compile(rf"({_C}) \((?:({_SAID_AS}) )?{_OPENQ}({_NAME}){_CLOSEQ}\)")
# "NemesIIS, tracked as CVE-…", "NemesIIS aka CVE-…"
_NAME_THEN_ID = re.compile(
    rf"(?<![\w-])({_TOKEN}),? \(?(?:aka|a\.k\.a\.|also known as|tracked as|also tracked as|identified as|assigned)"
    rf" ({_C})"
)
# "a vulnerability dubbed NemesIIS …" with one id nearby
_DUBBED_NAME = re.compile(
    rf"\b(?:dubbed|nicknamed|codenamed|code-named|christened|labell?ed|named|called|known as|referred to as)"
    rf" {_OPENQ}({_NAME})"
)
_ID_RE = re.compile(_C)

# What the thing being named is, read from the words before "dubbed": the last
# of these before the cue decides. A name given to malware, a campaign or a
# group in a sentence that also cites a CVE is not the CVE's nickname.
_VULN_NOUN_RE = re.compile(
    r"vulnerabilit|flaw|\bbug\b|weakness|zero-day|0-day|exploit chain|\bissue\b|CVE-\d{4}-\d+", re.I
)
_OTHER_NOUN_RE = re.compile(
    r"malware|campaign|backdoor|\bgroup\b|actor|ransomware|trojan|botnet|\btool\b|stealer|loader|operation|\bworm\b"
    r"|implant|framework|\bkit\b|\bgang\b|cluster|\bbot\b|wiper|spyware|\brat\b|technique|attack\b",
    re.I,
)

# Words that sit where a nickname would but never are one.
_STOP_TOKENS = frozenset(
    """
    vulnerability vulnerabilities flaw flaws bug bugs issue issues exploit exploits exploited critical high medium
    moderate important low severity cvss cvssv2 cvssv3 cvssv4 score base rce lpe poc patch patched patches update
    updates updated advisory advisories security remote code execution injection unauthenticated authenticated
    zero day kev epss nvd mitre cisa tracked also assigned unknown fixed actively this that these those the and
    with from have been which where when what were they their there into versions version affected affects product
    products vendor reserved rejected disputed published analysis proof concept details detail more info
    information description summary overview note notes type types category base temporal vector
    """.split()
)


def _is_coined(token: str) -> bool:
    """A made-up word: a capital after a lower-case letter or digit
    ("NemesIIS", "CitrixBleed", "regreSSHion") or a digit between letters
    ("Log4Shell"). Product names look like this too; the promotion checks
    deal with those."""
    if token.isupper() or token.islower():
        return bool(re.search(r"[A-Za-z]\d+[A-Za-z]", token)) and not token.isupper()
    return bool(re.search(r"[a-z0-9][A-Z]", token) or re.search(r"[A-Za-z]\d+[A-Za-z]", token))


def _clean_name(raw: str, *, need_coined: bool) -> str | None:
    """``raw`` as a nickname, or None when it can't be one."""
    from app.intelligence.autolinker import is_common_english_word

    tokens = raw.strip(" \"'“”‘’").split()
    # Trailing filler the name pattern swallowed ("NemesIIS RCE", "Dirty Pipe Is").
    while tokens and tokens[-1].lower() in _STOP_TOKENS | {"is", "in", "by", "on", "for", "to", "as"}:
        tokens.pop()
    if not tokens:
        return None
    if any(t.lower() in _STOP_TOKENS for t in tokens):
        return None
    name = " ".join(tokens)
    if not (NICKNAME_MIN_LEN <= len(name) <= NICKNAME_MAX_LEN):
        return None
    low = name.lower()
    if low.startswith(("cve", "cvss", "cwe", "ghsa", "http")):
        return None
    if len(tokens) == 1:
        if need_coined and not _is_coined(name):
            return None
        if not _is_coined(name) and (not name[0].isupper() or is_common_english_word(name)):
            return None
    elif need_coined or not all(t[0].isupper() or t[0].isdigit() for t in tokens):
        return None
    return name


def nickname_pairs(text: str) -> set[tuple[str, str]]:
    """Every ``(cve_id, name)`` pairing ``text`` states. Pure: no DB, no settings."""
    if not text:
        return set()
    text = canonicalize_cve_text(text)
    if "CVE-" not in text:
        return set()
    pairs: set[tuple[str, str]] = set()

    def add(cve_id: str, raw: str, *, need_coined: bool) -> None:
        name = _clean_name(raw, need_coined=need_coined)
        if name:
            pairs.add((cve_id, name))

    for m in _NAME_THEN_PAREN_ID.finditer(text):
        add(m.group(2), m.group(1), need_coined=True)
    for m in _ID_THEN_PAREN_NAME.finditer(text):
        add(m.group(1), m.group(3), need_coined=not m.group(2))
    for m in _NAME_THEN_ID.finditer(text):
        add(m.group(2), m.group(1), need_coined=True)
    for m in _DUBBED_NAME.finditer(text):
        before = text[max(0, m.start() - 90) : m.start()]
        vuln = [x.end() for x in _VULN_NOUN_RE.finditer(before)]
        other = [x.end() for x in _OTHER_NOUN_RE.finditer(before)]
        if not vuln or (other and max(other) > max(vuln)):
            continue
        nearby = set(_ID_RE.findall(text[max(0, m.start() - 160) : m.end() + 160]))
        if len(nearby) == 1:
            add(next(iter(nearby)), m.group(1), need_coined=False)
    return pairs


# ── Promotion: sightings → alias ──────────────────────────────────────


def _squash(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _names_own_product(name: str, cve) -> bool:
    """True when the CVE's own record (description, affected products, KEV
    entry) contains ``name``: it is the affected product or component."""
    haystack = _squash(f"{cve.description or ''} {cve.affected_products or ''} {cve.exploit_sources or ''}")
    return _squash(name) in haystack


async def _known_entity_forms(db: AsyncSession) -> set[str]:
    """Lower-cased names and aliases of every actor, malware family, tool,
    vendor, product and country: a nickname can't be one of them."""
    from app.models.country import Country
    from app.models.malware_family import MalwareFamily
    from app.models.product import Product
    from app.models.threat_actor import ThreatActor
    from app.models.tool import Tool
    from app.models.vendor import Vendor

    forms: set[str] = set()
    for model in (ThreatActor, MalwareFamily, Tool, Vendor, Product, Country):
        for name, aliases in (await db.execute(select(model.name, model.aliases))).all():
            forms.add((name or "").lower())
            forms.update(a.lower() for a in aliases or [] if a)
    forms.discard("")
    return forms


async def learn_cve_nicknames(
    db: AsyncSession,
    *,
    min_feeds: int = 3,
    window_days: int = LEARN_WINDOW_DAYS,
    dry_run: bool = False,
) -> dict:
    """Read the window's CVE-linked articles for name ↔ id pairings and add
    the ones enough feeds agree on to the CVE's aliases.

    A pairing is promoted when ``min_feeds`` different feeds state it and the
    name is not: another entity's name or alias, another CVE's alias, on the autolinker's
    false-positive or block lists, part of the CVE's own product data, or
    paired with more than ``MAX_CVES_PER_NAME`` CVEs. Returns counts and the
    promoted ``[cve_id, name, feeds]`` rows. Does not commit.
    """
    from app.intelligence.autolinker import _surface_form_filtered
    from app.models.cve import CVE, EntryCVE
    from app.models.entry import Entry

    cutoff = datetime.now(UTC) - timedelta(days=window_days)
    entry_ids = select(EntryCVE.entry_id).join(Entry, Entry.id == EntryCVE.entry_id).where(Entry.created_at >= cutoff)
    rows = await db.stream(
        select(Entry.feed_id, Entry.title, func.left(Entry.content_text, SCAN_CHARS)).where(
            Entry.created_at >= cutoff, Entry.id.in_(entry_ids)
        )
    )
    feeds_by_pair: dict[tuple[str, str], set[uuid.UUID]] = defaultdict(set)
    scanned = 0
    async for feed_id, title, body in rows:
        scanned += 1
        for pair in nickname_pairs(f"{title or ''}\n{body or ''}"):
            feeds_by_pair[pair].add(feed_id)

    # One spelling per name: fold case, keep the spelling most feeds used.
    folded: dict[tuple[str, str], dict[str, set[uuid.UUID]]] = defaultdict(dict)
    for (cve_id, name), feeds in feeds_by_pair.items():
        folded[(cve_id, name.lower())][name] = feeds
    cves_by_name: dict[str, set[str]] = defaultdict(set)
    for cve_id, low in folded:
        cves_by_name[low].add(cve_id)

    stats: dict = {"scanned": scanned, "pairings": len(folded), "promoted": 0, "added": []}
    candidates = {k: v for k, v in folded.items() if len(set().union(*v.values())) >= min_feeds}
    if not candidates:
        return stats
    known = await _known_entity_forms(db)
    # One name, one CVE: a name another CVE already carries (learned or typed
    # in by an analyst) is not added to a second one.
    taken = {
        (low, cve_id)
        for low, cve_id in (
            await db.execute(
                text("SELECT lower(a), c.cve_id FROM cves c, unnest(c.aliases) AS a WHERE lower(a) = ANY(:names)"),
                {"names": sorted({k[1] for k in candidates})},
            )
        ).all()
    }
    cves = {
        c.cve_id: c
        for c in (await db.execute(select(CVE).where(CVE.cve_id.in_({k[0] for k in candidates})))).scalars().all()
    }
    for (cve_id, low), spellings in sorted(candidates.items()):
        cve = cves.get(cve_id)
        name = max(spellings, key=lambda s: (len(spellings[s]), s))
        feeds = set().union(*spellings.values())
        if cve is None or low in {a.lower() for a in cve.aliases or []}:
            continue
        if (
            low in known
            or any(owner != cve_id for name_low, owner in taken if name_low == low)
            or _surface_form_filtered("cve", name)
            or len(cves_by_name[low]) > MAX_CVES_PER_NAME
            or _names_own_product(name, cve)
        ):
            logger.info("CVE nickname %r for %s not added: fails a promotion check", name, cve_id)
            continue
        stats["promoted"] += 1
        stats["added"].append([cve_id, name, len(feeds)])
        if not dry_run:
            cve.aliases = [*(cve.aliases or []), name]
            from app.services.outbox import emit_event

            await emit_event(
                db,
                "cve.nickname_learned",
                subject_type="cve",
                subject_id=cve_id,
                audience="all",
                payload={"nickname": name, "feeds": len(feeds)},
            )
            db.add(cve)
    if stats["promoted"] and not dry_run:
        await db.flush()
    return stats


# ── Analyst edits ─────────────────────────────────────────────────────


def display_aliases(aliases: list[str] | None) -> list[str]:
    """A CVE's aliases with the names first and other advisories' ids after."""
    names = cve_nicknames(aliases)
    return names + [a for a in aliases or [] if a and a not in names]


async def apply_cve_alias_edit(db: AsyncSession, cve, new_aliases: list[str], *, can_lift_blocks: bool) -> dict:
    """Replace a CVE's aliases with the list an analyst saved.

    A removed nickname goes on the do-not-recreate list (so the learner does
    not add it back and the autolinker stops matching it), and the entries
    that were linked only by that name, with no id and no remaining nickname in
    their text, are unlinked. When ``can_lift_blocks`` is set (an admin made
    the edit), an added nickname also comes off those lists, so a name can be
    moved from the wrong CVE to the right one. Anyone may block a name, but
    only an admin may unblock one: the false-positive list is shared by every
    entity type. Returns ``{"added": [...], "removed": [...],
    "unlinked": n}``; the caller queues the retro scan for added names.
    """
    from sqlalchemy import delete, or_, update

    from app.intelligence.cve import extract_cve_ids
    from app.intelligence.entity_resolution import deny_entity_names, normalize_entity_name, sync_fp_names
    from app.models.cve import EntryCVE
    from app.models.entity_index import EntityNameDenylist
    from app.models.entry import Entry

    cleaned = list(dict.fromkeys(a.strip() for a in new_aliases or [] if isinstance(a, str) and a.strip()))
    old = list(cve.aliases or [])
    kept = {a.lower() for a in cleaned}
    removed = [a for a in old if a.lower() not in kept]
    added = [a for a in cleaned if a.lower() not in {o.lower() for o in old}]
    cve.aliases = cleaned
    db.add(cve)

    added_names = cve_nicknames(added)
    if added_names and can_lift_blocks:
        forms = {normalize_entity_name(n, "cve").norm_exact for n in added_names} - {""}
        await db.execute(
            update(EntityNameDenylist)
            .where(EntityNameDenylist.entity_type == "cve", EntityNameDenylist.normalized_name.in_(forms))
            .values(active=False)
        )
        await sync_fp_names(db, remove=added_names)

    removed_names = cve_nicknames(removed)
    unlinked = 0
    if removed_names:
        await deny_entity_names(db, "cve", removed_names, reason="Nickname removed from the CVE by an analyst")
        remaining = [n.lower() for n in cve_nicknames(cleaned)]
        mentions = []
        for name in removed_names:
            pattern = f"%{name.replace('%', r'\%').replace('_', r'\_')}%"
            mentions += [Entry.title.ilike(pattern), Entry.content_text.ilike(pattern)]
        rows = await db.execute(
            select(Entry.id, Entry.title, Entry.summary, Entry.content_text)
            .join(EntryCVE, EntryCVE.entry_id == Entry.id)
            .where(EntryCVE.cve_id == cve.id, or_(*mentions))
        )
        orphaned = []
        for entry_id, title, summary, body in rows.all():
            text = f"{title or ''}\n{summary or ''}\n{body or ''}"
            if cve.cve_id in extract_cve_ids(text) or any(n in text.lower() for n in remaining):
                continue
            orphaned.append(entry_id)
        if orphaned:
            await db.execute(delete(EntryCVE).where(EntryCVE.cve_id == cve.id, EntryCVE.entry_id.in_(orphaned)))
            unlinked = len(orphaned)
            logger.info("Unlinked %d entries from %s: nickname(s) %s removed", unlinked, cve.cve_id, removed_names)
    await db.flush()
    return {"added": added, "removed": removed, "unlinked": unlinked}
