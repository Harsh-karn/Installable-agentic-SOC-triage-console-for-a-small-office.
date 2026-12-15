"""Add login_attempts table for persistent login rate limiting.

Revision ID: 0002_login_attempts
Revises: 0001_initial_schema
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_login_attempts"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("rate_key", sa.String(length=256), nullable=False),
        sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_login_attempts_key_ts",
        "login_attempts",
        ["rate_key", "attempted_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_login_attempts_key_ts", table_name="login_attempts")
    op.drop_table("login_attempts")
