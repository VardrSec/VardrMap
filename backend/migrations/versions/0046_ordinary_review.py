"""Track the Ordinary review capability separately from the Jobs status link."""

from alembic import op
import sqlalchemy as sa

revision = "0046ordinaryreview"
down_revision = "0045contactdesktoplink"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("contact_ordinary_review_expires", sa.DateTime(), nullable=True))


def downgrade():
    op.drop_column("api_keys", "contact_ordinary_review_expires")
