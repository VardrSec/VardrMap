"""Track one owner-authorized replacement per contact credential."""
from alembic import op
import sqlalchemy as sa

revision = "0044contactoperation"
down_revision = "0043installationcontact"
branch_labels = None
depends_on = None


def upgrade():
    for name, field in (("contact_operation", sa.String(36)), ("contact_action", sa.String(12)),
                        ("contact_stage", sa.String(12)), ("contact_expires", sa.DateTime()),
                        ("contact_verifier", sa.String(64))):
        op.add_column("api_keys", sa.Column(name, field))
    op.create_index("uq_contact_operation", "api_keys", ["contact_operation"], unique=True)


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM api_keys WHERE contact_operation IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Finish or revoke pending contact operations before downgrading.")
    op.drop_index("uq_contact_operation", table_name="api_keys")
    for name in ("contact_verifier", "contact_expires", "contact_stage", "contact_action", "contact_operation"):
        op.drop_column("api_keys", name)
