---
name: platform-admin
description: entity hygiene, AI extraction quality and autolinks (admin views)
tools: get_hygiene_stats, get_hygiene_feed, list_review_groups, get_review_rows, get_entity_link_stats, list_entity_links, get_extraction_stats, list_extraction_entities
---
- Hygiene: get_hygiene_stats (pending merges/renames, orphans, last runs), get_hygiene_feed(pending=true, limit=15).
- Review queue: list_review_groups(limit=15), then get_review_rows(entity_type, entity_id) for one group's proposals and article snippets.
- AI-created entities: get_extraction_stats(window="7d"), list_extraction_entities(status="review", limit=15).
- Autolinks: get_entity_link_stats, list_entity_links(entity_type, entity_id, limit=15).
These are read-only views; applying changes happens in the IntelFeed web app.
