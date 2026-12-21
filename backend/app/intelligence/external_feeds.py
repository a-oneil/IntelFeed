"""External intelligence feed ingestion: CISA KEV and Cybergeist."""

import logging
from datetime import UTC, date, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.enrichment.gateway import JOB_TOKEN_WAIT, SOURCE_REFUSALS
from app.intelligence.cve_ids import normalize_cve_id
from app.intelligence.entity_resolution import gate_aliases, resolve_entity_creation
from app.models.cve import CVE
from app.models.malware_family import MalwareFamily
from app.models.threat_actor import ThreatActor
from app.services.outbox import emit_event
from app.services.redis_client import get_redis

logger = logging.getLogger(__name__)

KEV_CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_REDIS_KEY = "intelfeed:kev:version"

CYBERGEIST_ACTOR_URL = "https://pubbucket.cybergeist.io/cybergeist.io-threatActor-public-feed.json"
CYBERGEIST_MALWARE_URL = "https://pubbucket.cybergeist.io/cybergeist.io-malware-public-feed.json"


def _parse_kev_date(value: str | None) -> date | None:
    """Parse a KEV catalog date string (YYYY-MM-DD) into a date, or None."""
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def coerce_exploit_sources(sources) -> list[dict]:
    """`cves.exploit_sources` as a list of `{"source": ...}` dicts.

    The column was written as dicts by the KEV sync and, for a while, as bare
    strings by the Metasploit sync, and calling `.get()` on a string stopped
    the KEV sync for two weeks. Every writer and reader goes through this so
    one malformed row cannot break a whole catalog run.
    """
    out: list[dict] = []
    for item in sources or []:
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, str) and item.strip():
            out.append({"source": item.strip()})
    return out


def apply_kev_record(cve_obj: CVE, kev_data: dict) -> bool:
    """Apply a KEV catalog record to a CVE. Returns True if newly added to KEV.

    Sets the first-class KEV columns, appends to exploit_sources, and promotes
    exploit_availability to 'active_exploitation' — unless an analyst manually
    set the exploit status (exploit_status_source == 'manual'), which is never
    overwritten by automated enrichment.
    """
    was_kev = bool(cve_obj.is_kev) or cve_obj.exploit_status == "kev"

    cve_obj.is_kev = True
    cve_obj.kev_date_added = _parse_kev_date(kev_data.get("dateAdded"))
    cve_obj.kev_due_date = _parse_kev_date(kev_data.get("dueDate"))

    existing_sources = coerce_exploit_sources(cve_obj.exploit_sources)
    if not any(s.get("source") == "kev" for s in existing_sources):
        cve_obj.exploit_sources = [*existing_sources, {"source": "kev", **kev_data}]
    elif existing_sources != list(cve_obj.exploit_sources or []):
        cve_obj.exploit_sources = existing_sources

    if cve_obj.exploit_status_source != "manual":
        cve_obj.exploit_status = "kev"
        cve_obj.exploit_availability = "active_exploitation"

    return not was_kev


async def sync_kev_feed(db: AsyncSession) -> dict:
    """Sync the CISA Known Exploited Vulnerabilities catalog.

    Sets each listed CVE's KEV columns (``apply_kev_record``) and stores the
    entry as the cisa_kev source's answer for the CVE (its context, through
    ``apply_source_result``); a CVE the catalog adds is created and queued for
    lookup, so NVD fills it through the enrichment queue (its switch, rate and
    budget) rather than here. Returns stats with the job counts.
    """
    from app.enrichment.adapters.cisa_kev import kev_result
    from app.enrichment.pipeline import apply_source_result, gateway_for
    from app.enrichment.queue import enqueue
    from app.services.claim_provenance import record_claim

    stats = {
        "fetched": 0,
        "changed": 0,
        "written": 0,
        "new": 0,
        "updated": 0,
        "skipped": 0,
        "errors": 0,
        "kev_additions": 0,
    }

    gateway, _ = await gateway_for(db, "cisa_kev", max_wait=JOB_TOKEN_WAIT)
    try:
        async with gateway.client(timeout=30) as client:
            resp = await client.get(KEV_CATALOG_URL)
            resp.raise_for_status()
            catalog = resp.json()
    except SOURCE_REFUSALS as e:
        logger.warning("KEV sync skipped: %s", e)
        return {**stats, "stopped": e.status}

    catalog_version = catalog.get("catalogVersion", "")
    r = await get_redis()
    cached_version = await r.get(KEV_REDIS_KEY)
    if cached_version == catalog_version:
        logger.info("KEV catalog unchanged (version %s), skipping", catalog_version)
        stats["skipped"] = len(catalog.get("vulnerabilities", []))
        return stats

    vulnerabilities = catalog.get("vulnerabilities", [])
    stats["fetched"] = len(vulnerabilities)
    logger.info("Processing %d KEV vulnerabilities (version %s)", len(vulnerabilities), catalog_version)

    # Batch-load existing CVEs for efficiency
    kev_cve_ids = [cid for v in vulnerabilities if (cid := normalize_cve_id(v.get("cveID")))]
    existing_result = await db.execute(select(CVE).where(CVE.cve_id.in_(kev_cve_ids)))
    existing_map = {cve.cve_id: cve for cve in existing_result.scalars().all()}

    new_cves: list[CVE] = []
    # Track CVEs newly added to KEV for correlation events
    kev_addition_cves: list[tuple[str, CVE]] = []  # (cve_id, cve_obj)
    # The exploit status each of those had before, and the KEV record itself.
    availability_before: dict[str, str | None] = {}
    kev_records: dict[str, dict] = {}
    claims: list[tuple[CVE, str, object]] = []

    for vuln in vulnerabilities:
        cve_id = normalize_cve_id(vuln.get("cveID"))
        if not cve_id:
            continue

        kev_data = {
            "dateAdded": vuln.get("dateAdded"),
            "requiredAction": vuln.get("requiredAction"),
            "dueDate": vuln.get("dueDate"),
            "knownRansomwareCampaignUse": vuln.get("knownRansomwareCampaignUse"),
            "vendorProject": vuln.get("vendorProject"),
            "product": vuln.get("product"),
            "vulnerabilityName": vuln.get("vulnerabilityName"),
            "shortDescription": vuln.get("shortDescription"),
        }

        cve_obj = existing_map.get(cve_id)
        if cve_obj:
            # Update existing CVE with KEV data (never overwrites manual exploit status)
            before = (cve_obj.exploit_availability, cve_obj.description)
            availability_before[cve_id] = cve_obj.exploit_availability
            newly_added = apply_kev_record(cve_obj, kev_data)
            # Store description from KEV if CVE has none
            if not cve_obj.description and kev_data.get("shortDescription"):
                cve_obj.description = kev_data["shortDescription"]
            if (cve_obj.exploit_availability, cve_obj.description) != before:
                stats["written"] += 1
            cve_obj.updated_at = datetime.now(UTC)
            if newly_added:
                kev_addition_cves.append((cve_id, cve_obj))
            stats["updated"] += 1
        else:
            # Create new CVE
            cve_obj = CVE(
                cve_id=cve_id,
                description=kev_data.get("shortDescription"),
                exploit_sources=[],
            )
            availability_before[cve_id] = None
            apply_kev_record(cve_obj, kev_data)
            db.add(cve_obj)
            existing_map[cve_id] = cve_obj
            new_cves.append(cve_obj)
            kev_addition_cves.append((cve_id, cve_obj))
            stats["new"] += 1
            stats["written"] += 1
        kev_records[cve_id] = kev_data
        claims.append((cve_obj, "exploit_availability", cve_obj.exploit_availability))
        if cve_obj.description and cve_obj.description == kev_data.get("shortDescription"):
            claims.append((cve_obj, "description", cve_obj.description))

    await db.flush()

    # Each listed CVE: what KEV wrote is claimed for it, and the entry is
    # stored as the source's answer (the profile's KEV context).
    for vuln in vulnerabilities:
        cve_obj = existing_map.get(vuln.get("cveID"))
        if cve_obj is None:
            continue
        applied = await apply_source_result(db, "cve", cve_obj.id, "cisa_kev", kev_result(vuln, via="sync-kev-feed"))
        stats["changed"] += applied.changed
    for cve_obj, field, value in claims:
        if cve_obj.exploit_status_source != "manual" or field == "description":
            await record_claim(
                db,
                entity_type="cve",
                entity_id=cve_obj.id,
                field=field,
                value=value,
                source_kind="enrichment",
                source_ref="cisa_kev",
            )

    # Generate correlation events for new KEV additions
    if kev_addition_cves:
        from app.intelligence.correlation_events import create_kev_addition_event
        from app.intelligence.cve import emit_risk_tier_change
        from app.services.ai_runs import subject_app_url

        for cve_id, cve_obj in kev_addition_cves:
            record = kev_records.get(cve_id, {})
            try:
                await create_kev_addition_event(db, cve_id, cve_obj.id)
                # KEV always means tier critical; "from" is the tier the same
                # evidence computed without the KEV flag.
                from app.intelligence.cve import compute_risk_tier

                before = compute_risk_tier(
                    is_kev=False,
                    epss_score=cve_obj.epss_score,
                    metasploit_module=cve_obj.metasploit_module,
                    github_poc_count=cve_obj.github_poc_count,
                    cvss_score=float(cve_obj.cvss_score) if cve_obj.cvss_score is not None else None,
                    severity=cve_obj.severity,
                )
                await emit_risk_tier_change(db, cve_obj, before)
                # A KEV addition to an already-critical CVE changes no tier,
                # so it gets its own event.
                await emit_event(
                    db,
                    "cve.kev_added",
                    subject_type="cve",
                    subject_id=cve_obj.cve_id,
                    audience="all",
                    payload={
                        "app_url": subject_app_url("cve", cve_obj.id),
                        "cvss": float(cve_obj.cvss_score) if cve_obj.cvss_score is not None else None,
                        "vendor": record.get("vendorProject"),
                        "product": record.get("product"),
                        "name": record.get("vulnerabilityName"),
                        "date_added": record.get("dateAdded"),
                        "due_date": record.get("dueDate"),
                        "ransomware_use": record.get("knownRansomwareCampaignUse"),
                    },
                )
                # KEV is the strongest exploitation evidence there is; the
                # status change it causes is announced like any other.
                was = availability_before.get(cve_id)
                if cve_obj.exploit_availability != was:
                    await emit_event(
                        db,
                        "cve.exploit_status_changed",
                        subject_type="cve",
                        subject_id=cve_obj.cve_id,
                        audience="all",
                        payload={"from": was, "to": cve_obj.exploit_availability, "source": "kev"},
                    )
                stats["kev_additions"] += 1
            except Exception:
                logger.warning("Failed to create KEV addition event for %s", cve_id, exc_info=True)

    # New CVEs go on the enrichment queue: NVD (and every other automatic
    # source) looks them up there, only while it is switched on.
    for cve_obj in new_cves:
        await enqueue(db, "cve", cve_obj.id, cve_obj.cve_id)

    await db.commit()

    # KEV addition changes severity signals on entries already covering the CVE
    if kev_addition_cves:
        from app.workers.signal_tasks import dispatch_cve_rescore

        for _, cve_obj in kev_addition_cves:
            dispatch_cve_rescore(cve_obj.id)

    await r.set(KEV_REDIS_KEY, catalog_version)
    logger.info("KEV sync complete: %d new, %d updated", stats["new"], stats["updated"])
    return stats


async def sync_cybergeist_threat_actors(db: AsyncSession) -> dict:
    """Sync threat actors from Cybergeist public feed.

    Returns the stats dict, with newly created actor IDs under ``new_entity_ids``.
    """
    stats = {"new": 0, "updated": 0, "skipped": 0, "errors": 0}
    new_entity_ids = []

    from app.enrichment.pipeline import gateway_for

    gateway, _ = await gateway_for(db, "cybergeist", max_wait=JOB_TOKEN_WAIT)
    try:
        async with gateway.client(timeout=30) as client:
            resp = await client.get(CYBERGEIST_ACTOR_URL)
            resp.raise_for_status()
            actors_data = resp.json()
    except SOURCE_REFUSALS as e:
        logger.warning("Cybergeist actors sync skipped: %s", e)
        return {**stats, "stopped": e.status, "new_entity_ids": []}

    if not isinstance(actors_data, list):
        actors_data = actors_data.get("objects", actors_data.get("data", []))

    logger.info("Processing %d Cybergeist threat actors", len(actors_data))

    for actor_data in actors_data:
        # Cybergeist uses "value" (lowercase) and "preferred" (proper case)
        raw_name = actor_data.get("preferred") or actor_data.get("value") or actor_data.get("name", "")
        name = raw_name.strip()
        if not name:
            continue

        # Build alias set: include the lowercase "value" form if different from canonical name
        new_aliases: set[str] = set()
        value_form = actor_data.get("value", "").strip()
        if value_form and value_form.lower() != name.lower():
            new_aliases.add(value_form)

        # Description may be a dict with "text" key or a plain string
        raw_desc = actor_data.get("description")
        desc_text = raw_desc.get("text", "") if isinstance(raw_desc, dict) else (raw_desc or "")

        try:
            # Resolver: exact + normalized lookup, tombstones, creation gates
            # (docs/engine-settings.md) — no override for syncs.
            decision = await resolve_entity_creation(db, "threat_actor", name, list(new_aliases), source="cybergeist")
            actor = decision.entity

            cybergeist_meta = {
                "publicUrl": actor_data.get("publicUrl"),
                "stixLink": actor_data.get("stixLink"),
                "description": desc_text[:1000] if desc_text else None,
                "cybergeist_id": actor_data.get("id"),
            }

            if actor:
                # Merge aliases as set union (gated: collisions/junk dropped)
                gated = await gate_aliases(db, "threat_actor", actor.name, sorted(new_aliases), entity_id=actor.id)
                existing_aliases = set(actor.aliases or [])
                merged = sorted(existing_aliases | set(gated))
                if merged != sorted(existing_aliases):
                    actor.aliases = merged
                # Store/update Cybergeist metadata
                meta = actor.metadata_ or {}
                meta["cybergeist"] = cybergeist_meta
                actor.metadata_ = meta

                # Fill in description if empty
                if not actor.description and desc_text:
                    actor.description = desc_text[:2000]

                stats["updated"] += 1
            elif decision.action != "create":
                # Tombstoned cross-type, gate-blocked, or held for adjudication —
                # don't resurrect the shadow the daily sync would otherwise recreate.
                stats["skipped"] += 1
            else:
                actor = ThreatActor(
                    name=name,
                    aliases=await gate_aliases(db, "threat_actor", name, sorted(new_aliases)),
                    description=desc_text[:2000] if desc_text else None,
                    metadata_={"cybergeist": cybergeist_meta},
                    created_via="cybergeist",
                )
                db.add(actor)
                await db.flush()
                new_entity_ids.append(str(actor.id))
                stats["new"] += 1
        except Exception:
            logger.exception("Error processing Cybergeist actor: %s", name)
            stats["errors"] += 1

    await db.commit()
    logger.info(
        "Cybergeist actors sync: %d new, %d updated, %d skipped, %d errors",
        stats["new"],
        stats["updated"],
        stats["skipped"],
        stats["errors"],
    )
    return {**stats, "new_entity_ids": new_entity_ids}


async def sync_cybergeist_malware(db: AsyncSession) -> dict:
    """Sync malware families from Cybergeist public feed.

    Returns the stats dict, with newly created malware IDs under ``new_entity_ids``.
    """
    stats = {"new": 0, "updated": 0, "skipped": 0, "errors": 0}
    new_entity_ids = []

    from app.enrichment.pipeline import gateway_for

    gateway, _ = await gateway_for(db, "cybergeist", max_wait=JOB_TOKEN_WAIT)
    try:
        async with gateway.client(timeout=30) as client:
            resp = await client.get(CYBERGEIST_MALWARE_URL)
            resp.raise_for_status()
            malware_data = resp.json()
    except SOURCE_REFUSALS as e:
        logger.warning("Cybergeist malware sync skipped: %s", e)
        return {**stats, "stopped": e.status, "new_entity_ids": []}

    if not isinstance(malware_data, list):
        malware_data = malware_data.get("objects", malware_data.get("data", []))

    logger.info("Processing %d Cybergeist malware families", len(malware_data))

    for entry in malware_data:
        # Cybergeist uses "value" (lowercase) and "preferred" (proper case)
        raw_name = entry.get("preferred") or entry.get("value") or entry.get("name", "")
        name = raw_name.strip()
        if not name:
            continue

        # Build alias set: include the lowercase "value" form if different from canonical name
        new_aliases: set[str] = set()
        value_form = entry.get("value", "").strip()
        if value_form and value_form.lower() != name.lower():
            new_aliases.add(value_form)

        # Description may be a dict with "text" key or a plain string
        raw_desc = entry.get("description")
        desc_text = raw_desc.get("text", "") if isinstance(raw_desc, dict) else (raw_desc or "")

        try:
            # Resolver: exact + normalized lookup, tombstones, creation gates
            # (docs/engine-settings.md) — no override for syncs.
            decision = await resolve_entity_creation(db, "malware", name, list(new_aliases), source="cybergeist")
            malware = decision.entity

            cybergeist_meta = {
                "publicUrl": entry.get("publicUrl"),
                "stixLink": entry.get("stixLink"),
                "description": desc_text[:1000] if desc_text else None,
                "cybergeist_id": entry.get("id"),
            }

            if malware:
                # Merge aliases as set union (gated: collisions/junk dropped)
                gated = await gate_aliases(db, "malware", malware.name, sorted(new_aliases), entity_id=malware.id)
                existing_aliases = set(malware.aliases or [])
                merged = sorted(existing_aliases | set(gated))
                if merged != sorted(existing_aliases):
                    malware.aliases = merged
                # Store/update Cybergeist metadata
                meta = malware.metadata_ or {}
                meta["cybergeist"] = cybergeist_meta
                malware.metadata_ = meta

                if not malware.description and desc_text:
                    malware.description = desc_text[:2000]

                stats["updated"] += 1
            elif decision.action != "create":
                # Tombstoned cross-type, gate-blocked, or held for adjudication —
                # don't let the daily sync recreate it.
                stats["skipped"] += 1
            else:
                malware = MalwareFamily(
                    name=name,
                    aliases=await gate_aliases(db, "malware", name, sorted(new_aliases)),
                    description=desc_text[:2000] if desc_text else None,
                    metadata_={"cybergeist": cybergeist_meta},
                    created_via="cybergeist",
                )
                db.add(malware)
                await db.flush()
                new_entity_ids.append(str(malware.id))
                stats["new"] += 1
        except Exception:
            logger.exception("Error processing Cybergeist malware: %s", name)
            stats["errors"] += 1

    await db.commit()
    logger.info(
        "Cybergeist malware sync: %d new, %d updated, %d skipped, %d errors",
        stats["new"],
        stats["updated"],
        stats["skipped"],
        stats["errors"],
    )
    return {**stats, "new_entity_ids": new_entity_ids}
