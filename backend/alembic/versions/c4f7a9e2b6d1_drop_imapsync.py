"""Drop the imapsync table

Nothing runs imapsync jobs: the mailcow imapsync runner was never kept.

Revision ID: c4f7a9e2b6d1
Revises: e8b4d2a6c1f3
Create Date: 2026-11-30 18:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c4f7a9e2b6d1"
down_revision: str | None = "e8b4d2a6c1f3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_table("imapsync")


def downgrade() -> None:
    op.create_table(
        "imapsync",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user2", sa.String(length=255), nullable=False),
        sa.Column("host1", sa.String(length=255), nullable=False),
        sa.Column("authmech1", sa.Enum("PLAIN", "LOGIN", "CRAM-MD5"), server_default="PLAIN", nullable=False),
        sa.Column("regextrans2", sa.String(length=255), server_default="", nullable=False),
        sa.Column("authmd51", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("domain2", sa.String(length=255), server_default="", nullable=False),
        sa.Column("subfolder2", sa.String(length=255), server_default="", nullable=False),
        sa.Column("user1", sa.String(length=255), nullable=False),
        sa.Column("password1", sa.String(length=255), nullable=False),
        sa.Column("exclude", sa.String(length=500), server_default="", nullable=False),
        sa.Column("maxage", sa.Integer(), server_default="0", nullable=False),
        sa.Column("mins_interval", sa.Integer(), server_default="0", nullable=False),
        sa.Column("maxbytespersecond", sa.String(length=5), server_default="0", nullable=False),
        sa.Column("port1", sa.Integer(), nullable=False),
        sa.Column("enc1", sa.Enum("TLS", "SSL", "PLAIN"), server_default="TLS", nullable=False),
        sa.Column("delete2duplicates", sa.Boolean(), server_default="1", nullable=False),
        sa.Column("delete1", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("delete2", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("automap", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("skipcrossduplicates", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("custom_params", sa.String(length=512), server_default="", nullable=False),
        sa.Column("timeout1", sa.Integer(), server_default="600", nullable=False),
        sa.Column("timeout2", sa.Integer(), server_default="600", nullable=False),
        sa.Column("subscribeall", sa.Boolean(), server_default="1", nullable=False),
        sa.Column("dry", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("is_running", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("returned_text", sa.Text(), nullable=True),
        sa.Column("last_run", sa.TIMESTAMP(), nullable=True),
        sa.Column("success", sa.Boolean(), nullable=True),
        sa.Column("exit_status", sa.String(length=50), nullable=True),
        sa.Column("active", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column(
            "modified",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
