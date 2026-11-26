"""Persist investigation attempts, reports, reviews, and per-node progress."""

from alembic import op
import sqlalchemy as sa

revision = "0005_agentic_investigation"
down_revision = "0004_risk_prioritization"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'investigations',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('finding_id', sa.Uuid(), nullable=True),
        sa.Column('finding_key', sa.Uuid(), nullable=False),
        sa.Column('retry_of', sa.Uuid(), nullable=True),
        sa.Column('status', sa.String(length=24), nullable=False),
        sa.Column('request_json', sa.JSON(), nullable=False),
        sa.Column('report_json', sa.JSON(), nullable=True),
        sa.Column('review_json', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['retry_of'], ['investigations.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_investigations_finding_created', 'investigations', ['finding_key', 'created_at', 'id'], unique=False)
    op.create_table(
        'investigation_steps',
        sa.Column('investigation_id', sa.Uuid(), nullable=False),
        sa.Column('node', sa.String(length=24), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('result', sa.JSON(), nullable=False),
        sa.Column('recorded_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('investigation_id', 'node'),
        sa.UniqueConstraint('investigation_id', 'position', name='uq_investigation_step_position'),
    )

def downgrade() -> None:
    op.drop_table('investigation_steps')
    op.drop_index('ix_investigations_finding_created', table_name='investigations')
    op.drop_table('investigations')
