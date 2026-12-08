"""Add the api_token table

Tokens of the admin API, by name: only the SHA-256 of each token is kept,
and read-only tokens may only read.

Revision ID: 3b9e5d7a2c4f
Revises: f2b6c9d4e8a1
Create Date: 2026-12-08 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "3b9e5d7a2c4f"
down_revision: str | None = "f2b6c9d4e8a1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "api_token",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("access", sa.Enum("ro", "rw"), nullable=False, server_default="rw"),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.current_timestamp()),
        sa.Column("last_used", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("api_token_name_key", "api_token", ["name"], unique=True)
    op.create_index("api_token_token_hash_key", "api_token", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_table("api_token")
