"""Split new CVEs out of novel_entity; drop correlation signals that only repeat a requirement match.

Revision ID: b4d6f8h0j2l4
Revises: a3c5e7g9i1k3
Create Date: 2026-12-22

`novel_entity` is now for actors, malware and tools, and a new CVE is its own
`new_cve` signal. `correlation_event` no longer fires for a requirement match,
which `pir_match` already scores. Stored signals follow the same rules here, so
the 30-day firing rates (which set each signal's weight) are right on the first
nightly run and not only once every old entry has been rescored.

A stored `novel_entity` that leads with a CVE is relabeled whole. If an actor,
malware or tool was also named behind the CVE, a rescore adds its own signal.
"""

from alembic import op

revision = "b4d6f8h0j2l4"
down_revision = "a3c5e7g9i1k3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        UPDATE entry_signals s
        SET signal_type = 'new_cve',
            score = 1.0,
            explanation = 'New CVE ' || (s.payload->'entities'->0->>'name'),
            payload = jsonb_build_object('cve_ids', (
                SELECT jsonb_agg(e->>'name')
                FROM jsonb_array_elements(s.payload->'entities') e
                WHERE e->>'type' = 'CVE'
            ))
        WHERE s.signal_type = 'novel_entity'
          AND s.payload->'entities'->0->>'type' = 'CVE'
        """
    )
    op.execute(
        """
        DELETE FROM entry_signals s
        WHERE s.signal_type = 'correlation_event'
          AND EXISTS (
            SELECT 1 FROM correlation_event_records r
            WHERE r.entry_id = s.entry_id AND r.event_type = 'requirement_match'
          )
          AND NOT EXISTS (
            SELECT 1 FROM correlation_event_records r
            WHERE r.entry_id = s.entry_id AND r.event_type <> 'requirement_match'
          )
        """
    )


def downgrade() -> None:
    # The dropped correlation signals come back when an entry is rescored.
    op.execute(
        """
        DELETE FROM entry_signals s
        WHERE s.signal_type = 'new_cve'
          AND EXISTS (
            SELECT 1 FROM entry_signals n WHERE n.entry_id = s.entry_id AND n.signal_type = 'novel_entity'
          )
        """
    )
    op.execute(
        """
        UPDATE entry_signals s
        SET signal_type = 'novel_entity',
            explanation = 'First mention of CVE ''' || (s.payload->'cve_ids'->>0) || '''',
            payload = jsonb_build_object('entities', (
                SELECT jsonb_agg(jsonb_build_object('type', 'CVE', 'name', c, 'prior_articles', 0))
                FROM jsonb_array_elements_text(s.payload->'cve_ids') c
            ))
        WHERE s.signal_type = 'new_cve'
        """
    )
