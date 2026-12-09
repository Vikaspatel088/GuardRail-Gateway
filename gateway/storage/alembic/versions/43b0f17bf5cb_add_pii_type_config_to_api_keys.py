"""add_pii_type_config_to_api_keys

Revision ID: 43b0f17bf5cb
Revises: 001_initial_schema
Create Date: 2026-11-28 01:12:35.481936

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "43b0f17bf5cb"
down_revision: str | None = "001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "api_keys", sa.Column("pii_type_config", sa.JSON(), nullable=False, server_default="{}")
    )


def downgrade() -> None:
    op.drop_column("api_keys", "pii_type_config")
