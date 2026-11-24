"""mTLS: pinned client certificate thumbprints

Revision ID: 0011
Revises: 0010
"""
import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("clients", sa.Column("mtls_thumbprints", sa.JSON(), nullable=False, server_default="[]"))


def downgrade() -> None:
    op.drop_column("clients", "mtls_thumbprints")
