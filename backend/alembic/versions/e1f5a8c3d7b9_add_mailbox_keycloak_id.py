"""Add the keycloak_id of a mailbox

The Keycloak account that signs in to the webmail as the mailbox.

Revision ID: e1f5a8c3d7b9
Revises: d7a3c9e5f1b2
Create Date: 2026-12-05 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e1f5a8c3d7b9"
down_revision: str | None = "d7a3c9e5f1b2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("mailbox", sa.Column("keycloak_id", sa.String(36), nullable=True))
    op.create_index("mailbox_keycloak_id_key", "mailbox", ["keycloak_id"], unique=True)


def downgrade() -> None:
    op.drop_index("mailbox_keycloak_id_key", "mailbox")
    op.drop_column("mailbox", "keycloak_id")
