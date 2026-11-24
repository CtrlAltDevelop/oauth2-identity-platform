"""RAR details on codes/refresh tokens, JAR flag and security profile on clients

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("authorization_codes", sa.Column("authorization_details", sa.JSON(), nullable=True))
    op.add_column("refresh_tokens", sa.Column("authorization_details", sa.JSON(), nullable=True))
    op.add_column("clients", sa.Column("require_signed_request", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("clients", sa.Column("security_profile", sa.String(length=16), nullable=True))


def downgrade() -> None:
    op.drop_column("clients", "security_profile")
    op.drop_column("clients", "require_signed_request")
    op.drop_column("refresh_tokens", "authorization_details")
    op.drop_column("authorization_codes", "authorization_details")
