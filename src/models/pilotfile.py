import base64
from typing import List

from sqlalchemy import (
    BigInteger,
    Float,
    String,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlmodel import Column, Field, SQLModel

from ..lib.ursadb import decode_path, encode_path


def encode_pilot_name(name: str) -> str:
    """Encode a path into valid UTF-8 text for the pilotfile.name column."""
    if not name.startswith("b64:") and "\x00" not in name:
        try:
            name.encode("utf-8")
            return name
        except UnicodeEncodeError:
            pass
    return "b64:" + base64.b64encode(encode_path(name)).decode("ascii")


def decode_pilot_name(value: str) -> str:
    """Reverse `encode_pilot_name` back to the surrogateescape path."""
    if value.startswith("b64:"):
        return decode_path(base64.b64decode(value[4:], validate=True))
    return value


class PilotName(TypeDecorator):
    """Stores POSIX file paths reversibly in a PostgreSQL text column."""

    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encode_pilot_name(value)

    def process_result_value(self, value, dialect):
        return None if value is None else decode_pilot_name(value)


class PilotFile(SQLModel, table=True):
    """A file of the cost guard's pilot: the largest indexed files and a
    seeded random sample of the others, indexed once more in datasets of
    their own, so that a rule's query can be tried on the pilot before
    the search is queued.
    """

    __table_args__ = (
        UniqueConstraint("backend", "name", name="uq_pilotfile_name"),
    )

    id: int | None = Field(default=None, primary_key=True)
    backend: str
    """The ursadb that holds the pilot."""
    name: str = Field(sa_column=Column(PilotName, nullable=False))
    size: int = Field(sa_column=Column(BigInteger, nullable=False))
    weight: float = Field(
        default=1.0,
        sa_column=Column(Float, nullable=False, server_default="1"),
    )
    """How many indexed files this one stands for: 1 for a large file
    that is in the pilot as itself, more for a sampled one."""
    taints: List[str] = Field(
        default_factory=list,
        sa_column=Column(ARRAY(String), nullable=False, server_default="{}"),
    )
    """The taints of the dataset the file is indexed in."""
