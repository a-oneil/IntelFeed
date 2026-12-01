"""What may become a row in the country catalog.

The catalog is seeded with the world's countries. Rows created later from
article text were mostly not countries: regions ("Middle East", "NATO"), US
states ("Hawaii", "Wisconsin"), cities ("Istanbul"), bare codes ("US", "CN"),
translations ("Belgien") and placeholders ("Unknown"), often carrying a real
country's ISO code. A code shared by two rows sent ransomware victims and
actor links to the wrong one. So a new row needs an assigned ISO 3166-1
alpha-2 code that no existing row holds, and a name that is a place-name a
country can have.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.actor_attributes import normalize_country

#: The officially assigned ISO 3166-1 alpha-2 codes (249).
ISO_3166_ALPHA2 = frozenset(
    """
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
    CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO
    FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE
    JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO
    MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW
    PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM
    TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
    """.split()
)

#: US states and DC: articles name them as victim locations, never as countries.
US_STATES = frozenset(
    "alabama|alaska|arizona|arkansas|california|colorado|connecticut|delaware|florida|hawaii|idaho|"
    "illinois|indiana|iowa|kansas|kentucky|louisiana|maine|maryland|massachusetts|michigan|minnesota|"
    "mississippi|missouri|montana|nebraska|nevada|new hampshire|new jersey|new mexico|new york|"
    "north carolina|north dakota|ohio|oklahoma|oregon|pennsylvania|rhode island|south carolina|"
    "south dakota|tennessee|texas|utah|vermont|virginia|washington|west virginia|wisconsin|wyoming|"
    "district of columbia|washington dc|washington d.c.".split("|")
)


def country_name_reason(name: str) -> str | None:
    """Why ``name`` can never be a country row, or None."""
    from app.intelligence.entity_resolution import is_region_name

    cleaned = (name or "").strip()
    if normalize_country(cleaned) is None:
        return "placeholder"
    if is_region_name(cleaned):
        return "region_name"
    if cleaned.casefold() in US_STATES:
        return "us_state"
    if len(cleaned) <= 3 and cleaned.isupper():
        return "bare_code"
    return None


async def country_creation_reason(db: AsyncSession, name: str, iso_code: str | None) -> str | None:
    """Why a new country row named ``name`` with ``iso_code`` must not be
    created, or None when it may be."""
    from app.models.country import Country

    reason = country_name_reason(name)
    if reason:
        return reason
    code = (iso_code or "").strip().upper()
    if not code:
        return "no_iso_code"
    if code not in ISO_3166_ALPHA2:
        return "invalid_iso_code"
    taken = await db.scalar(select(Country.name).where(func.upper(Country.iso_code) == code).limit(1))
    if taken:
        return "iso_code_taken"
    return None


async def move_country_references(db: AsyncSession, old_id, new_id) -> dict[str, int]:
    """Point everything that names country ``old_id`` at ``new_id``.

    The generic entity merge moves article links only; deleting the merged
    country then cascades away actors' target countries and campaign
    countries and nulls victims', vendors' and actors' country. Rows already
    pointing at ``new_id`` win a conflict; the old ones are dropped."""
    from sqlalchemy import text

    params = {"old": old_id, "new": new_id}
    moved: dict[str, int] = {}

    async def run(label: str, sql: str) -> None:
        result = await db.execute(text(sql), params)
        moved[label] = moved.get(label, 0) + (result.rowcount or 0)

    for table, column in (
        ("ransomware_victims", "country_id"),
        ("victim_disclosures", "country_id"),
        ("vendors", "country_id"),
        ("threat_actors", "origin_country_id"),
    ):
        await run(table, f"UPDATE {table} SET {column} = :new WHERE {column} = :old")
    for table, owner in (("threat_actor_target_countries", "threat_actor_id"), ("campaign_countries", "campaign_id")):
        await run(
            table,
            f"UPDATE {table} t SET country_id = :new WHERE t.country_id = :old AND NOT EXISTS "
            f"(SELECT 1 FROM {table} k WHERE k.{owner} = t.{owner} AND k.country_id = :new)",
        )
        await db.execute(text(f"DELETE FROM {table} WHERE country_id = :old"), params)
    await run(
        "intel_profiles",
        "UPDATE intel_profiles SET country_ids = CASE WHEN :new = ANY(country_ids) "
        "THEN array_remove(country_ids, :old) ELSE array_replace(country_ids, :old, :new) END "
        "WHERE :old = ANY(country_ids)",
    )
    await run(
        "entity_notes",
        "UPDATE entity_notes SET entity_id = :new WHERE entity_type = 'country' AND entity_id = :old",
    )
    for table, owner in (("user_entity_watches", "created_by"), ("campaign_entities", "campaign_id")):
        await run(
            table,
            f"UPDATE {table} t SET entity_id = :new WHERE t.entity_type = 'country' AND t.entity_id = :old "
            f"AND NOT EXISTS (SELECT 1 FROM {table} k WHERE k.{owner} = t.{owner} "
            f"AND k.entity_type = 'country' AND k.entity_id = :new)",
        )
        await db.execute(text(f"DELETE FROM {table} WHERE entity_type = 'country' AND entity_id = :old"), params)
    return moved
