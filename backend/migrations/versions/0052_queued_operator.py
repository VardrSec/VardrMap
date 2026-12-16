"""Record the operator who queued a job; retain legacy jobs with unknown operator."""
from alembic import op
import sqlalchemy as sa

revision = "0052queuedoperator"
down_revision = "0051dashboardrunauthority"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scan_jobs", sa.Column("queued_by", sa.String(), nullable=True))


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM scan_jobs WHERE queued_by IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Retain queued operator records.")
    op.drop_column("scan_jobs", "queued_by")
