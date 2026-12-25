"""Statements that every search runs. Each is put together once, and
planned once by each connection: after a pause, either takes longer than to
run it."""

from typing import Any

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import asyncpg
from sqlalchemy.engine import Result
from sqlalchemy.exc import NotSupportedError
from sqlalchemy.sql.selectable import LABEL_STYLE_TABLENAME_PLUS_COL
from sqlmodel import Session
from sqlmodel.sql.expression import Select, SelectOfScalar


class Prepared:
    def __init__(self, name: str, statement: Any, first: str = "") -> None:
        """A statement by the `name` its connections know it by, and SQL
        to run `first` in the same round trip. Each of the two has its own
        snapshot, so the statement sees what locks taken `first` have
        waited for."""
        if isinstance(statement, str):
            statement = text(statement)
        # Of models. What is no column of one needs a name.
        selects = isinstance(statement, (Select, SelectOfScalar))
        if selects:
            labels = LABEL_STYLE_TABLENAME_PLUS_COL
            statement = statement.set_label_style(labels)
        # This dialect numbers the parameters, as PREPARE needs them.
        sql: Any = statement.compile(dialect=asyncpg.dialect())
        fixed = {k: v for k, v in sql.params.items() if v is not None}
        given = [f"fixed_{k}" if k in fixed else k for k in sql.positiontup]
        run: Any = text(f"{first} EXECUTE {name}(:{', :'.join(given)})")
        run = run.bindparams(**{f"fixed_{k}": v for k, v in fixed.items()})
        if selects:
            options = statement.get_execution_options()
            query: Any = statement
            run = query.from_statement(run).execution_options(**options)
        self.name, self.run, self.plain = name, run, statement
        self.prepare = f"PREPARE {name} AS {sql}"

    def __call__(
        self, session: Session, some: int = 0, /, **values: Any
    ) -> Result[Any]:
        """All rows at once, or, of a text with many, `some` at a time from
        a cursor, which can't take the kept plan."""
        connection = session.connection()
        if some:
            plain = self.plain.execution_options(yield_per=some)
            return connection.execute(plain, values)
        if self.name not in connection.info:
            plain = {"no_parameters": True}  # A "%" is one.
            try:
                connection.exec_driver_sql(self.prepare, None, plain)
                connection.info[self.name] = True
            except BaseException:  # A timeout, maybe: is it prepared?
                connection.detach()  # Closed after this session.
                raise
        try:
            return session.execute(self.run, values)
        except NotSupportedError:  # A migration changed what it returns.
            connection.detach()
            raise
