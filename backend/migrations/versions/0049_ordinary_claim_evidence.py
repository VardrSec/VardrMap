"""Retain evidence-only identity for an observed plain claim."""

from alembic import op
import sqlalchemy as sa

revision = "0049ordinaryclaimevidence"
down_revision = "0048localdiagnostics"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ordinary_claim_evidence",
        sa.Column("job_id", sa.String(), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(), nullable=False),
        sa.Column("owner", sa.String(), nullable=False),
        sa.Column("origin", sa.String(500), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("upload_token_hash", sa.String(64), nullable=False),
        sa.Column("installation_binding", sa.String(64), nullable=False),
        sa.Column("run_id", sa.String(32), nullable=False),
        sa.Column("association_sha256", sa.String(64), nullable=False),
        sa.Column("released", sa.Boolean(), nullable=False),
        sa.Column("terminal_status", sa.String(20), nullable=True),
        sa.Column("terminal_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("installation_binding", "run_id", name="uq_ordinary_claim_run"),
    )


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM ordinary_claim_evidence LIMIT 1")).first() is not None:
        raise RuntimeError("Retain Ordinary claim evidence. Roll back code without dropping retained evidence.")
    op.drop_table("ordinary_claim_evidence")
