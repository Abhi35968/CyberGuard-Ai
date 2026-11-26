"""Preserve the component name as declared by the SBOM."""

import sqlalchemy as sa
from alembic import op

revision = "0006_package_identity"
down_revision = "0005_agentic_investigation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("components", sa.Column("original_name", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("components", "original_name")
