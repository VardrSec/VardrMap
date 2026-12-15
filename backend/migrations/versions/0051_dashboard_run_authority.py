"""Retain explicit, single-job dashboard execution authorizations."""
from alembic import op
import sqlalchemy as sa

revision = "0051dashboardrunauthority"
down_revision = "0050ordinarystopreceipt"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("contact_dashboard_dispatch_expires", sa.DateTime()))
    op.create_table(
        "dashboard_run_authorities",
        sa.Column("job_id", sa.String(), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("engagement_id", sa.String(), nullable=False),
        sa.Column("owner_id", sa.String(), nullable=False),
        sa.Column("contact_id", sa.String(), nullable=False),
        sa.Column("binding", sa.String(64), nullable=False),
        sa.Column("session_hash", sa.String(64), nullable=False),
        sa.Column("snapshot_hash", sa.String(64), nullable=False),
        sa.Column("requested_at", sa.DateTime(), nullable=False),
        sa.Column("start_expires_at", sa.DateTime(), nullable=False),
        sa.Column("redeemed_at", sa.DateTime()),
        sa.Column("token_hash", sa.String(64), unique=True),
        sa.Column("token_expires_at", sa.DateTime()),
    )


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM dashboard_run_authorities LIMIT 1")).first() is not None:
        raise RuntimeError("Retain dashboard execution authorizations; do not discard original authority.")
    op.drop_table("dashboard_run_authorities")
    op.drop_column("api_keys", "contact_dashboard_dispatch_expires")
