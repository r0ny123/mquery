from typing import Optional

from sqlalchemy import BigInteger, Index, Text, text
from sqlmodel import Column, Field, SQLModel


class WebhookOutbox(SQLModel, table=True):
    """A webhook POST, written with the matches it reports and kept until
    a while after it is sent (see webhooks.py)."""

    __table_args__ = (
        Index(
            "ix_webhookoutbox_due",
            "next_try",
            postgresql_where=text("sent IS NULL"),
        ),
    )

    id: Optional[int] = Field(
        default=None, sa_column=Column(BigInteger, primary_key=True)
    )
    source: str = Field(index=True)
    """A search's job id, or livehunt:<rule set id>."""
    url: str
    key: str
    """The Idempotency-Key header: the same on every try."""
    body: str = Field(sa_column=Column(Text, nullable=False))
    created: int = Field(sa_column=Column(BigInteger, nullable=False))
    next_try: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    """None: given up (see `error`)."""
    attempts: int = 0
    sent: Optional[int] = Field(default=None, sa_column=Column(BigInteger))
    error: Optional[str] = None
