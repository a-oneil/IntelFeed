"""Add a partial index on ai_results holding only failed runs.

Revision ID: u5v9w3x7y1z4
Revises: t4u8v2w6x0y3
Create Date: 2026-12-16

The Prompts table counts each prompt's failed runs over 30 days
(GET /api/ai/tasks/usage). A run failed when its parsed_result has an
"_error" key or an "_extraction_status" of provider_error / parse_error, so
counting them otherwise reads every run's parsed_result, the bulk of this
table's size (about 200 ms warm and 1.6 s cold on 98k rows). Failures are a
few hundred rows a month, so an index over just those rows makes the count
cheap without touching successful runs. The WHERE clause must stay
identical to FAILED_RUN_SQL in app/api/ai_tasks.py, or the planner cannot
use the index.
"""

from alembic import op

revision = "u5v9w3x7y1z4"
down_revision = "t4u8v2w6x0y3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A plain build, not CONCURRENTLY. Migrations run when the api starts, and
    # a concurrent build waits for every open transaction, so one connection
    # left idle in a transaction would hang the start. A plain build waits only
    # for writers and pauses inserts into ai_results while it reads the table
    # (about two seconds for 100k rows).
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_ai_results_failed_created "
        "ON ai_results (created_at, task_id) "
        "WHERE (parsed_result ? '_error' "
        "OR (parsed_result ->> '_extraction_status') IN ('provider_error', 'parse_error'))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_ai_results_failed_created")
