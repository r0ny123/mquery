"""Statements that every search runs. Each is put together once, and
planned once by each connection: after a pause, either takes longer than to
run it."""

from typing import Any

from sqlalchemy import event, text
from sqlalchemy.dialects.postgresql import asyncpg, psycopg2
from sqlalchemy.engine import Connection, Engine, Result
from sqlalchemy.exc import MultipleResultsFound, NotSupportedError
from sqlmodel import Session
from sqlmodel.sql.expression import Select, SelectOfScalar

PLAIN = {"no_parameters": True}  # A "%" is one.
# To run `first` where a few rows of a large table are looked up: Postgres
# keeps a plan that reads all of it if the table was small when it made the
# plan. Without an index, a statement seems dear enough then to compile it.
BY_INDEX = "SET LOCAL enable_seqscan = off; SET LOCAL jit = off;"


class Prepared:
    def __init__(self, name: str, statement: Any, first: str = "") -> None:
        """A statement by the `name` its connections know it by, and SQL
        to run `first` in the same round trip. Each of the two has its own
        snapshot, so the statement sees what locks taken `first` have
        waited for."""
        if isinstance(statement, str):
            statement = text(statement)
        # This dialect numbers the parameters, as PREPARE needs them.
        sql: Any = statement.compile(dialect=asyncpg.dialect())
        self.name, self.statement = name, statement
        self.prepare = f"PREPARE {name} AS {sql}"
        run = text(f"{first} EXECUTE {name}(:{', :'.join(sql.positiontup)})")
        self.run = str(run.compile(dialect=psycopg2.dialect()))
        self.fixed = {k: v for k, v in sql.params.items() if v is not None}
        self.models = isinstance(statement, (Select, SelectOfScalar))

    def __call__(
        self, session: Session, some: int = 0, /, **values: Any
    ) -> Result[Any]:
        """All rows at once, or, of a text with many, `some` at a time from
        a cursor, which can't take the kept plan."""
        connection = session.connection()
        if some:
            plain = self.statement.execution_options(yield_per=some)
            return connection.execute(plain, values)
        self._plan(connection)
        try:
            if not self.models:
                return connection.exec_driver_sql(
                    self.run, {**self.fixed, **values}
                )
            # SQLAlchemy knows how to read the rows of its own statement
            # from the last time.
            return session.execute(
                self.statement,
                values,
                execution_options={"prepared": self.run},
            )
        except NotSupportedError:  # A migration changed what it returns.
            connection.detach()
            raise

    def read(self, engine: Engine, **values: Any) -> dict[str, Any] | None:
        """One independent lookup, as the driver returns it. Avoid the
        round trips to start and roll back a read-only transaction. The
        pool restores the isolation level on return."""
        with engine.connect() as connection:
            connection.execution_options(isolation_level="AUTOCOMMIT")
            self._plan(connection)
            driver: Any = connection.connection.dbapi_connection
            try:
                with driver.cursor() as cursor:
                    cursor.execute(self.run, {**self.fixed, **values})
                    if cursor.rowcount > 1:
                        raise MultipleResultsFound()
                    row = cursor.fetchone()
                    if row is None:
                        return None
                    names = (field.name for field in cursor.description)
                    return dict(zip(names, row, strict=True))
            except BaseException:
                connection.invalidate()
                raise

    def _plan(self, connection: Connection) -> None:
        if self.name not in connection.info:
            try:
                connection.exec_driver_sql(self.prepare, None, PLAIN)
                connection.info[self.name] = True
            except BaseException:  # A timeout, maybe: is it prepared?
                connection.detach()  # Closed after this session.
                raise

    def sql(self, session: Session, **values: Any) -> str:
        """The call, for `at_once`."""
        connection = session.connection()
        self._plan(connection)
        cursor: Any = connection.connection.cursor()
        return cursor.mogrify(self.run, {**self.fixed, **values}).decode()


def at_once(session: Session, *calls: str) -> None:
    """Run the calls, if any, in one round trip, each with a snapshot of its
    own. What they return is lost."""
    if calls:
        session.connection().exec_driver_sql("; ".join(calls), None, PLAIN)


@event.listens_for(Engine, "before_cursor_execute", retval=True)
def _run_prepared(
    connection: Any, cursor: Any, sql: str, given: Any, context: Any, _: bool
) -> Any:
    return context.execution_options.get("prepared", sql), given
