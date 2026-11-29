"""Drop the quarantine table and quarantine user columns

Nothing fills the quarantine table: the rspamd metadata exporter and
the PHP side from mailcow were never kept.

Revision ID: b5e2d7f1c3a8
Revises: 7d3e1b5a9c42
Create Date: 2026-11-28 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b5e2d7f1c3a8"
down_revision: str | None = "7d3e1b5a9c42"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

USER_ACL_COLUMNS = ("quarantine", "quarantine_attachments", "quarantine_notification", "quarantine_category")


def upgrade() -> None:
    op.drop_table("quarantine")
    for column in USER_ACL_COLUMNS:
        op.drop_column("user_acl", column)
    op.drop_column("user_attributes", "quarantine_notification")
    op.drop_column("user_attributes", "quarantine_category")


def downgrade() -> None:
    op.add_column(
        "user_attributes",
        sa.Column(
            "quarantine_notification",
            sa.Enum("never", "hourly", "daily", "weekly"),
            server_default="hourly",
            nullable=False,
        ),
    )
    op.add_column(
        "user_attributes",
        sa.Column(
            "quarantine_category", sa.Enum("add_header", "reject", "all"), server_default="reject", nullable=False
        ),
    )
    for column in USER_ACL_COLUMNS:
        op.add_column("user_acl", sa.Column(column, sa.Boolean(), server_default="1", nullable=False))
    op.create_table(
        "quarantine",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("qid", sa.String(length=30), nullable=False),
        sa.Column("subject", sa.String(length=500), nullable=True),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("ip", sa.String(length=50), nullable=True),
        sa.Column("action", sa.String(length=20), server_default="unknown", nullable=False),
        sa.Column("symbols", sa.JSON(), nullable=False),
        sa.Column("fuzzy_hashes", sa.JSON(), nullable=False),
        sa.Column("sender", sa.String(length=255), server_default="unknown", nullable=False),
        sa.Column("rcpt", sa.String(length=255), nullable=True),
        sa.Column("msg", sa.Text(), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("notified", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("user", sa.String(length=255), server_default="unknown", nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
