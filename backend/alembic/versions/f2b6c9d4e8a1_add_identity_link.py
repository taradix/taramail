"""Add the identity_link table

The account of an OpenID Connect provider that signs in to the webmail as a
mailbox: at most one per mailbox, and one mailbox per account.

Revision ID: f2b6c9d4e8a1
Revises: d7a3c9e5f1b2
Create Date: 2026-12-05 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f2b6c9d4e8a1"
down_revision: str | None = "d7a3c9e5f1b2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "identity_link",
        sa.Column("username", sa.String(255), sa.ForeignKey("mailbox.username", ondelete="CASCADE"), primary_key=True),
        sa.Column("issuer", sa.String(255), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
    )
    op.create_index("identity_link_issuer_subject_key", "identity_link", ["issuer", "subject"], unique=True)


def downgrade() -> None:
    op.drop_table("identity_link")
