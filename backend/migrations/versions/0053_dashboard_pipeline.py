"""Record one signed-in authorization for each stage in an automatic pipeline."""
from alembic import op
import sqlalchemy as sa

revision = "0053dashboardpipeline"
down_revision = "0052queuedoperator"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("dashboard_run_authorities", sa.Column(
        "pipeline", sa.Boolean(), nullable=False, server_default=sa.false(),
    ))


def downgrade():
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM dashboard_run_authorities WHERE pipeline = true LIMIT 1"
    )).first():
        raise RuntimeError("Retain authorized pipeline records.")
    op.drop_column("dashboard_run_authorities", "pipeline")
