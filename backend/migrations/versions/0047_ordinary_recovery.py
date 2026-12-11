"""Retain the exact Ordinary execution-to-journal recovery association."""

from alembic import op
import sqlalchemy as sa

revision = "0047ordinaryrecovery"
down_revision = "0046ordinaryreview"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ordinary_recovery_associations",
        sa.Column("job_id", sa.String(), sa.ForeignKey("job_executions.job_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("engagement_id", sa.String(), nullable=False),
        sa.Column("installation_binding", sa.String(64), nullable=False),
        sa.Column("run_id", sa.String(32), nullable=False),
        sa.Column("association_sha256", sa.String(64), nullable=False),
        sa.UniqueConstraint("installation_binding", "run_id", name="uq_ordinary_recovery_run"),
    )


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM ordinary_recovery_associations LIMIT 1")).first() is not None:
        raise RuntimeError("Retain Ordinary recovery associations. Roll back code without dropping retained evidence.")
    op.drop_table("ordinary_recovery_associations")
