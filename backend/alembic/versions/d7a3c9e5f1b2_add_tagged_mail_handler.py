"""Add the tagged_mail_handler user attribute

Mail to user+tag@domain is filed into a subfolder, gets the tag in its subject, or neither.

Revision ID: d7a3c9e5f1b2
Revises: c4f7a9e2b6d1
Create Date: 2026-12-01 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d7a3c9e5f1b2"
down_revision: str | None = "c4f7a9e2b6d1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("user_attributes", sa.Column("tagged_mail_handler", sa.Enum("subfolder", "subject", "none"), server_default="none", nullable=False))


def downgrade() -> None:
    op.drop_column("user_attributes", "tagged_mail_handler")
