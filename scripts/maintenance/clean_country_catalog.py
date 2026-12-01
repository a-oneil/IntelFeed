"""Clean the country catalog: merge other names for a country into it, and
delete rows that are not countries.

Before ``app/intelligence/country_catalog.py`` article analysis created a
country row for any place name the model returned, with the model's ISO code.
That made regions ("Middle East" with Montenegro's ME), US states ("Hawaii"
with US), bare codes ("US", "CN"), translations ("Belgien") and placeholders
("Unknown"), and code lookups then filed ransomware victims under them.

1. MERGE: each name below folds into its catalog country through the entity
   merge (``POST /api/entities/country/merge``): article links, victims,
   vendors, actor origins and target countries, campaigns, intel profiles,
   notes and watches move, and the name becomes an alias.
2. NOT_COUNTRIES: victims and disclosures filed under one of these through its
   ISO code move to the catalog country holding that code ("South America"
   held SA: those victims are in Saudi Arabia); actors whose origin is one of
   them lose it (text and link); then the row is deleted through the country
   delete endpoint, which drops its article links and relationships.

Names not found are skipped. Dry run by default; ``--go`` writes.

    docker compose -f docker-compose.prod.yml exec api python scripts/maintenance/clean_country_catalog.py
    ... --go
"""

import argparse
import asyncio
import sys

sys.path.insert(0, "/app")

from sqlalchemy import func, select, text, update  # noqa: E402

import app.models  # noqa: E402,F401
from app.database import async_session  # noqa: E402
from app.intelligence.country_catalog import ISO_3166_ALPHA2, country_name_reason  # noqa: E402
from app.models.country import Country  # noqa: E402
from app.models.threat_actor import ThreatActor  # noqa: E402

#: Another name for a catalog country → that country.
MERGE = {
    "US": "United States",
    "Hawaii": "United States",
    "South Carolina": "United States",
    "Wisconsin": "United States",
    "CN": "China",
    "ZA": "South Africa",
    "Belgien": "Belgium",
    "Türkiye": "Turkey",
    "Istanbul": "Turkey",
    "U.A.E.": "United Arab Emirates",
    "United Kingdom of Great Britain and Northern Ireland": "United Kingdom",
    "Côte d'Ivoire": "Ivory Coast",
    "Democratic Republic of Congo": "Democratic Republic of the Congo",
    "Republic of Congo": "Congo",
    "Republic of the Congo": "Congo",
    "São Tomé and Príncipe": "Sao Tome and Principe",
    "Vatican City State": "Vatican City",
    "Gaza": "Palestine",
    "Kyiv": "Ukraine",
    "Trinidad": "Trinidad and Tobago",
}

#: Regions, blocs, former states and placeholders: not countries.
NOT_COUNTRIES = [
    "99 countries",
    "Africa",
    "African countries",
    "Asia",
    "Asia Pacific",
    "Commonwealth of Independent States",
    "EU",
    "Europe",
    "European Union",
    "Gulf",
    "Latin America",
    "Middle East",
    "NATO",
    "NATO countries",
    "NATO member states",
    "North Africa",
    "North America",
    "Oceania",
    "South America",
    "South Asia",
    "Southeast Asia",
    "Soviet Union",
    "Unknown",
    "Unknown (Global)",
    "West Africa",
    "Western Europe",
    "Worldwide",
]


async def _by_name(db, name: str) -> Country | None:
    return (await db.execute(select(Country).where(Country.name == name))).scalar_one_or_none()


async def _counts(db, cid) -> str:
    row = (
        await db.execute(
            text(
                "SELECT (SELECT count(*) FROM entry_countries WHERE country_id = :c),"
                " (SELECT count(*) FROM ransomware_victims WHERE country_id = :c),"
                " (SELECT count(*) FROM threat_actors WHERE origin_country_id = :c)"
            ),
            {"c": cid},
        )
    ).one()
    return f"{row[0]} articles, {row[1]} victims, {row[2]} actor origins"


async def main(go: bool) -> None:
    # The endpoints also drop search documents and queue an autolinker refresh,
    # which a rollback does not undo: a dry run only reports.
    from app.api.entity_profiles import EntityMergeRequest, delete_country, merge_entities

    async with async_session() as db:
        print("── Merge into the catalog country")
        for name, keeper_name in MERGE.items():
            row, keeper = await _by_name(db, name), await _by_name(db, keeper_name)
            if row is None:
                continue
            if keeper is None:
                print(f"  ! {name}: no country named {keeper_name}; skipped")
                continue
            print(f"  {name} → {keeper_name} ({await _counts(db, row.id)})")
            if not go:
                continue
            await merge_entities(
                entity_type="country",
                body=EntityMergeRequest(keeper_id=keeper.id, merge_ids=[row.id]),
                user=None,
                db=db,
            )
            # A bare code ("US") as an alias would match ordinary text.
            if country_name_reason(name) == "bare_code":
                await db.refresh(keeper)
                keeper.aliases = [a for a in keeper.aliases or [] if a != name]

        print("── Not countries: re-file code-matched victims, clear actor origins, delete")
        for name in NOT_COUNTRIES:
            row = await _by_name(db, name)
            if row is None:
                continue
            print(f"  {name} [{row.iso_code or '-'}] ({await _counts(db, row.id)})")
            code = (row.iso_code or "").upper()
            holder = None
            if code in ISO_3166_ALPHA2:
                holder = (
                    await db.execute(
                        select(Country)
                        .where(
                            func.upper(Country.iso_code) == code,
                            Country.id != row.id,
                            Country.name.not_in(NOT_COUNTRIES),
                            Country.name.not_in(list(MERGE)),
                        )
                        .order_by(func.coalesce(func.cardinality(Country.aliases), 0).desc(), Country.first_seen_at)
                        .limit(1)
                    )
                ).scalar()
            for table in ("ransomware_victims", "victim_disclosures"):
                n = await db.scalar(text(f"SELECT count(*) FROM {table} WHERE country_id = :c"), {"c": row.id})
                if n and holder is not None:
                    print(f"      {n} {table} → {holder.name} (code {code})")
                    if go:
                        await db.execute(
                            text(f"UPDATE {table} SET country_id = :new WHERE country_id = :old"),
                            {"new": holder.id, "old": row.id},
                        )
                elif n:
                    print(f"      {n} {table} lose their country (no catalog country holds {code or 'a code'})")
            if not go:
                continue
            await db.execute(
                update(ThreatActor)
                .where(ThreatActor.origin_country_id == row.id)
                .values(origin_country_id=None, country=None)
            )
            await delete_country(country_id=row.id, user=None, db=db)

        if not go:
            print("\nDry run — nothing written. Pass --go to write.")
            return
        await db.commit()
        print("\nWritten.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--go", action="store_true", help="Write the changes (default: dry run)")
    asyncio.run(main(parser.parse_args().go))
