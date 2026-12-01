"""Repair threat actors' stored origin country.

Before ``app/services/actor_country.py`` the country was set by the first
article to give one (often the victim's country) and stored twice, as text and
as a link, by writers that set one or the other. This script:

1. Applies reviewed decisions from a CSV (``--decisions``): columns ``id`` and
   ``decision`` (``clear`` or ``set``) and, for ``set``, ``value``. Rows with no
   decision are skipped. Each decision is recorded as the ``--as`` user's
   analyst claim, so a cleared country stays clear: ingest, the gap-fill, the
   seed script and enrichment sources won't refill it.
2. Normalizes every other actor: text that names a country becomes that
   country's name (``CN`` → ``China``) and the link follows the text; a link to
   something that is not a country (the "Unknown" country entity) is dropped;
   with no text, a link becomes its country's name. Text that names no country
   (a region) is listed, and cleared only with ``--clear-regions``.
3. Lists the countries that are not countries (``Unknown``) to delete afterwards
   from the country profile or the ``delete_entity`` tool, which also removes
   their article links and relationships.

Dry run by default: prints every change and writes nothing. Pass ``--go`` to
write. Changed actors are re-indexed for search after the commit.

Run inside the api container:
    docker compose -f docker-compose.prod.yml exec api python scripts/maintenance/repair_actor_countries.py \\
        --decisions /app/scripts/actor_country_decisions.csv --as aoneil
    ... --go
"""

import argparse
import asyncio
import csv
import sys
import uuid

sys.path.insert(0, "/app")

from sqlalchemy import or_, select  # noqa: E402

import app.models  # noqa: E402,F401
from app import entity_types  # noqa: E402
from app.database import async_session  # noqa: E402
from app.intelligence.actor_attributes import normalize_country  # noqa: E402
from app.models.country import Country  # noqa: E402
from app.models.threat_actor import ThreatActor  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.actor_country import resolve_country, set_actor_country  # noqa: E402
from app.services.claim_provenance import record_analyst_value  # noqa: E402


def _load_decisions(path: str) -> dict[uuid.UUID, tuple[str, str]]:
    out: dict[uuid.UUID, tuple[str, str]] = {}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            decision = (row.get("decision") or "").strip().lower()
            if not decision:
                continue
            if decision not in ("clear", "set"):
                raise SystemExit(f"{row.get('name')}: decision must be clear or set, not {decision!r}")
            value = (row.get("value") or "").strip()
            if decision == "set" and not value:
                raise SystemExit(f"{row.get('name')}: decision set needs a value")
            out[uuid.UUID(row["id"])] = (decision, value)
    return out


def _show(actor: ThreatActor, names: dict) -> str:
    link = names.get(actor.origin_country_id, "-") if actor.origin_country_id else "-"
    return f"{actor.country or '-'} / link {link}"


async def main(args) -> None:
    decisions = _load_decisions(args.decisions) if args.decisions else {}

    async with async_session() as db:
        user_id = None
        if decisions:
            if not args.as_user:
                raise SystemExit("--as <username> is required with --decisions (they are recorded as that analyst's)")
            user = (await db.execute(select(User).where(User.username == args.as_user))).scalar_one_or_none()
            if user is None:
                raise SystemExit(f"No user {args.as_user!r}")
            user_id = user.id

        names = {c.id: c.name for c in (await db.execute(select(Country))).scalars()}
        junk_countries = {cid: name for cid, name in names.items() if normalize_country(name) is None}

        actors = (
            (
                await db.execute(
                    select(ThreatActor).where(
                        or_(
                            ThreatActor.country.is_not(None),
                            ThreatActor.origin_country_id.is_not(None),
                            ThreatActor.id.in_(list(decisions) or [uuid.uuid4()]),
                        )
                    )
                )
            )
            .scalars()
            .all()
        )

        changed: list[ThreatActor] = []
        regions: list[ThreatActor] = []
        missing = set(decisions) - {a.id for a in actors}
        for actor_id in missing:
            print(f"  ! decision for {actor_id}: no such actor")

        print("── Reviewed decisions")
        for actor in actors:
            if actor.id not in decisions:
                continue
            decision, value = decisions[actor.id]
            before = _show(actor, names)
            if not await set_actor_country(db, actor, value if decision == "set" else None):
                print(f"  ! {actor.name}: {value!r} is not a country; skipped")
                continue
            names.setdefault(actor.origin_country_id, actor.country)
            await record_analyst_value(db, entity_types.THREAT_ACTOR, actor.id, "country", actor.country, user_id)
            changed.append(actor)
            print(f"  {decision:5} {actor.name}: {before} → {_show(actor, names)}")

        print("── Normalized")
        for actor in actors:
            if actor.id in decisions:
                continue
            before = (actor.country, actor.origin_country_id)
            shown = _show(actor, names)
            if actor.country:
                country = await resolve_country(db, actor.country)
                linked = actor.origin_country_id
                if country is None and linked in names and linked not in junk_countries:
                    # Text is a region or a typo, the link a real country: the link names it.
                    actor.country = names[linked]
                elif country is None:
                    regions.append(actor)
                    actor.origin_country_id = None
                    if args.clear_regions:
                        actor.country = None
                else:
                    actor.country = country.name
                    actor.origin_country_id = country.id
            elif actor.origin_country_id in junk_countries or actor.origin_country_id not in names:
                actor.origin_country_id = None
            else:
                actor.country = names[actor.origin_country_id]
            if (actor.country, actor.origin_country_id) != before:
                changed.append(actor)
                print(f"  {actor.name}: {shown} → {_show(actor, names)}")

        suffix = " (cleared)" if args.clear_regions else " (kept; --clear-regions clears)"
        print("── Text that names no country" + suffix)
        for actor in regions:
            print(f"  {actor.name}: {actor.country or '(cleared)'}")

        print("── Not countries: delete these country entities afterwards")
        for cid, name in junk_countries.items():
            print(f"  {name} ({cid})")

        print(f"\n{len(changed)} actors change ({len([a for a in changed if a.id in decisions])} by decision).")
        if not args.go:
            await db.rollback()
            print("Dry run — nothing written. Pass --go to write.")
            return
        await db.commit()

    from app.intelligence.correlation_cache import invalidate_entity_cache
    from app.services.entity_indexer import index_single_entity

    for actor in changed:
        await invalidate_entity_cache("threat_actor", str(actor.id))
        await index_single_entity("threat_actor", actor)
    print("Written and re-indexed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--decisions", help="CSV with id, decision (clear|set) and value columns")
    parser.add_argument("--as", dest="as_user", help="Username the decisions are recorded under")
    parser.add_argument("--clear-regions", action="store_true", help="Also clear country text that names no country")
    parser.add_argument("--go", action="store_true", help="Write the changes (default: dry run)")
    asyncio.run(main(parser.parse_args()))
