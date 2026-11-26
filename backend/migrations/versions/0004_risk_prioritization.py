"""Persist organizational risk assessments and dependency impact snapshots."""

from alembic import op
import sqlalchemy as sa

revision = "0004_risk_prioritization"
down_revision = "0003_vulnerability_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'risk_assessments',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('finding_id', sa.Uuid(), nullable=True),
        sa.Column('finding_key', sa.Uuid(), nullable=False),
        sa.Column('scan_id', sa.Uuid(), nullable=False),
        sa.Column('finding_detected_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('scored_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('policy_version', sa.String(length=48), nullable=False),
        sa.Column('policy_json', sa.JSON(), nullable=False),
        sa.Column('score', sa.Numeric(precision=5, scale=2), nullable=False),
        sa.Column('priority', sa.String(length=12), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=False),
        sa.Column('missing', sa.JSON(), nullable=False),
        sa.Column('finding_snapshot', sa.JSON(), nullable=False),
        sa.Column('inputs', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_risk_finding_history', 'risk_assessments', ['finding_key', 'scored_at', 'id'], unique=False)
    op.create_index('ix_risk_scan_finding_time', 'risk_assessments', ['scan_id', 'finding_id', 'scored_at', 'id'], unique=False)
    op.create_table(
        'dependency_impacts',
        sa.Column('assessment_id', sa.Uuid(), nullable=False),
        sa.Column('snapshot', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['assessment_id'], ['risk_assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('assessment_id'),
    )
    op.create_table(
        'risk_factors',
        sa.Column('assessment_id', sa.Uuid(), nullable=False),
        sa.Column('key', sa.String(length=32), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('value', sa.JSON(), nullable=False),
        sa.Column('normalized', sa.Double(), nullable=False),
        sa.Column('weight', sa.Integer(), nullable=False),
        sa.Column('points', sa.Numeric(precision=20, scale=14), nullable=False),
        sa.Column('missing', sa.Boolean(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['assessment_id'], ['risk_assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('assessment_id', 'key'),
    )

def downgrade() -> None:
    op.drop_table('risk_factors')
    op.drop_table('dependency_impacts')
    op.drop_index('ix_risk_scan_finding_time', table_name='risk_assessments')
    op.drop_index('ix_risk_finding_history', table_name='risk_assessments')
    op.drop_table('risk_assessments')
