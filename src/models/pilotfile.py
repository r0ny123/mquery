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

from ..lib.ursadb import decode_path, encodable, encode_path


class PilotName(TypeDecorator):
    """Stores POSIX file paths reversibly in a PostgreSQL text column.

    A name that is not plain UTF-8 text (or already looks like a key) is
    kept as "b64:" and the base64 of its bytes.
    """

    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.startswith("b64:") or "\x00" in value or not encodable(value):
            return "b64:" + base64.b64encode(encode_path(value)).decode()
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.startswith("b64:"):
            return decode_path(base64.b64decode(value[4:], validate=True))
        return value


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
