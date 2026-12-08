"""Bind contact credentials and retain deliberate revocation."""
from alembic import op
import sqlalchemy as sa

revision = "0043installationcontact"
down_revision = "0042jobuploadclaim"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("installation_binding", sa.String(64)))
    op.add_column("api_keys", sa.Column("revoked_at", sa.DateTime()))
    op.create_index("uq_contact_binding", "api_keys", ["installation_binding"], unique=True)


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM api_keys WHERE installation_binding IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Retain installation bindings and revocation history; restore a verified backup.")
    op.drop_index("uq_contact_binding", table_name="api_keys")
    op.drop_column("api_keys", "revoked_at")
    op.drop_column("api_keys", "installation_binding")
