"""Expire the active installation contact's desktop job-context capability."""
from alembic import op
import sqlalchemy as sa

revision = "0045contactdesktoplink"
down_revision = "0044contactoperation"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("contact_desktop_link_expires", sa.DateTime(), nullable=True))


def downgrade():
    op.drop_column("api_keys", "contact_desktop_link_expires")
