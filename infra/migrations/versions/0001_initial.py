"""initial (empty) revision

Revision ID: 0001
Revises:
Create Date: 2026-12-09
"""

from collections.abc import Sequence

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # No product tables yet. pgvector is enabled by infra/docker/init.sql.
    pass


def downgrade() -> None:
    pass
