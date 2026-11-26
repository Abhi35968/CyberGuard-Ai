"""Persist replacement SBOM comparison attempts and report items."""

import sqlalchemy as sa
from alembic import op

revision = "0008_sbom_comparison"
down_revision = "0007_continuous_monitoring"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sbom_comparisons",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("application_id", sa.Uuid(), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("original_scan_id", sa.Uuid(), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("replacement_scan_id", sa.Uuid(), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("retry_of", sa.Uuid(), sa.ForeignKey("sbom_comparisons.id", ondelete="SET NULL")),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("policy_version", sa.String(48), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text()),
        sa.CheckConstraint("original_scan_id <> replacement_scan_id", name="ck_comparison_distinct_scans"),
    )
    op.create_index("ix_comparison_history", "sbom_comparisons", ["application_id", "created_at", "id"])
    op.create_index("ix_comparison_pair", "sbom_comparisons", ["original_scan_id", "replacement_scan_id", "created_at"])
    op.create_index("uq_comparison_exclusive_pair", "sbom_comparisons", ["original_scan_id", "replacement_scan_id"],
                    unique=True, postgresql_where=sa.text("status IN ('pending', 'running', 'completed')"))
    op.create_table(
        "sbom_comparison_items",
        sa.Column("comparison_id", sa.Uuid(), sa.ForeignKey("sbom_comparisons.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("kind", sa.String(12), primary_key=True),
        sa.Column("position", sa.Integer(), primary_key=True),
        sa.Column("category", sa.String(24), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
    )
    op.create_index("ix_comparison_items_filter", "sbom_comparison_items", ["comparison_id", "kind", "category", "position"])


def downgrade() -> None:
    op.drop_table("sbom_comparison_items")
    op.drop_table("sbom_comparisons")
