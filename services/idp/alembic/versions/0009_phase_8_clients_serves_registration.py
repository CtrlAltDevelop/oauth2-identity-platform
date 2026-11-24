"""phase 8 resource-server binding and registration tokens

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("clients", sa.Column("audiences_served", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("clients", sa.Column("registration_token_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("clients", "registration_token_hash")
    op.drop_column("clients", "audiences_served")
