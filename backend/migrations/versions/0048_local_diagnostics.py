"""Store inert local diagnostic requests and their original observed results."""

from alembic import op
import sqlalchemy as sa

revision = "0048localdiagnostics"
down_revision = "0047ordinaryrecovery"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("contact_local_diagnostic_expires", sa.DateTime(), nullable=True))
    op.create_table(
        "local_diagnostics",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(), sa.ForeignKey("programs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("owner_id", sa.String(), nullable=False),
        sa.Column("installation_binding", sa.String(64), nullable=False),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("result", sa.JSON(none_as_null=True)),
        sa.Column("requested_at", sa.DateTime(), nullable=False),
        sa.Column("observed_at", sa.DateTime()),
        sa.Column("stop_requested_at", sa.DateTime()),
    )
    op.create_index("ix_local_diagnostics_engagement_id", "local_diagnostics", ["engagement_id"])


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM local_diagnostics LIMIT 1")).first() is not None:
        raise RuntimeError("Retain local diagnostic results. Roll back code without dropping retained evidence.")
    op.drop_table("local_diagnostics")
    op.drop_column("api_keys", "contact_local_diagnostic_expires")
