"""Establish the migration baseline before application tables are introduced."""

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Record the initial revision in Alembic's version table."""


def downgrade() -> None:
    """Remove the initial revision from Alembic's version history."""
