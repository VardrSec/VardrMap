"""Retain the owned Stop receipt for an associated Ordinary run."""

from alembic import op
import sqlalchemy as sa

revision = "0050ordinarystopreceipt"
down_revision = "0049ordinaryclaimevidence"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("ordinary_recovery_associations", sa.Column("stop_receipt", sa.JSON(), nullable=True))


def downgrade():
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM ordinary_recovery_associations WHERE stop_receipt IS NOT NULL LIMIT 1"
    )).first() is not None:
        raise RuntimeError("Retain Ordinary Stop receipts. Roll back code without dropping retained evidence.")
    op.drop_column("ordinary_recovery_associations", "stop_receipt")
