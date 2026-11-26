"""Store recurring monitoring settings, runs, observations and alerts."""

import sqlalchemy as sa
from alembic import op

revision = "0007_continuous_monitoring"
down_revision = "0006_package_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "monitoring_settings",
        sa.Column("application_id", sa.Uuid(), sa.ForeignKey("applications.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("interval_minutes", sa.Integer(), nullable=False),
        sa.Column("risk_threshold", sa.Integer(), nullable=False),
        sa.Column("last_successful_at", sa.DateTime(timezone=True)),
        sa.Column("next_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("interval_minutes BETWEEN 15 AND 10080", name="ck_monitoring_interval"),
        sa.CheckConstraint("risk_threshold BETWEEN 1 AND 30", name="ck_monitoring_risk_threshold"),
    )
    op.create_index("ix_monitoring_due", "monitoring_settings", ["enabled", "next_at"])
    op.create_table(
        "monitoring_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("application_id", sa.Uuid(), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("scans.id")),
        sa.Column("baseline_run_id", sa.Uuid(), sa.ForeignKey("monitoring_runs.id", ondelete="SET NULL")),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        *[sa.Column(name, sa.Integer(), nullable=False) for name in (
            "risk_threshold", "components_checked", "components_skipped", "successful_lookups",
            "failed_lookups", "findings_observed", "changes_detected",
        )],
        sa.Column("source_failures", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text()),
        sa.Column("package_checks", sa.JSON(), nullable=False),
    )
    op.create_index("ix_monitoring_run_history", "monitoring_runs", ["application_id", "created_at", "id"])
    op.create_index("ix_monitoring_run_claim", "monitoring_runs", ["status", "lease_until", "created_at"])
    op.create_index(
        "uq_monitoring_active_run", "monitoring_runs", ["application_id"], unique=True,
        postgresql_where=sa.text("status IN ('pending', 'running')"),
    )
    op.create_table(
        "monitoring_observations",
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("monitoring_runs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("component_id", sa.Uuid(), sa.ForeignKey("components.id"), primary_key=True),
        sa.Column("advisory_id", sa.String(160), primary_key=True),
        sa.Column("observation", sa.JSON(), nullable=False),
    )
    op.create_table(
        "monitoring_alerts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("application_id", sa.Uuid(), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("monitoring_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("component_id", sa.Uuid(), sa.ForeignKey("components.id"), nullable=False),
        sa.Column("advisory_id", sa.String(160), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("transition_key", sa.String(64), nullable=False),
        sa.Column("previous_value", sa.JSON(), nullable=False),
        sa.Column("current_value", sa.JSON(), nullable=False),
        sa.Column("priority", sa.String(12), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("application_id", "transition_key", name="uq_monitoring_transition"),
    )
    op.create_index("ix_monitoring_alert_history", "monitoring_alerts", ["application_id", "created_at", "id"])
    op.create_index("ix_monitoring_alert_run", "monitoring_alerts", ["run_id"])


def downgrade() -> None:
    op.drop_table("monitoring_alerts")
    op.drop_table("monitoring_observations")
    op.drop_table("monitoring_runs")
    op.drop_table("monitoring_settings")
