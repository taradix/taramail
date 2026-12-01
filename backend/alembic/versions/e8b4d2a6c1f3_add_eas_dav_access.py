"""Add the eas_access and dav_access user attributes

Like mailcow, a mailbox can be denied ActiveSync and CalDAV/CardDAV
without losing the other protocols.

Revision ID: e8b4d2a6c1f3
Revises: b5e2d7f1c3a8
Create Date: 2026-11-30 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e8b4d2a6c1f3"
down_revision: str | None = "b5e2d7f1c3a8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COLUMNS = ("eas_access", "dav_access")


def upgrade() -> None:
    for column in COLUMNS:
        op.add_column("user_attributes", sa.Column(column, sa.Boolean(), server_default="1", nullable=False))


def downgrade() -> None:
    for column in COLUMNS:
        op.drop_column("user_attributes", column)
