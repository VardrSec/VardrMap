"""Bind legacy job result uploads to the winning claim."""

from alembic import op
import sqlalchemy as sa

revision = "0042jobuploadclaim"
down_revision = "0041persistentruntime"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scan_jobs", sa.Column("upload_token_hash", sa.String(64), nullable=True))


def downgrade():
    op.drop_column("scan_jobs", "upload_token_hash")
