from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool
from alembic import context
from sqlmodel import SQLModel
from logging.config import fileConfig

from mquery.config import app_config, database_connect_args  # type: ignore
from mquery.models.agentgroup import AgentGroup  # type: ignore # noqa
from mquery.models.configentry import ConfigEntry  # type: ignore # noqa
from mquery.models.generation import CatalogFile, IndexGeneration  # type: ignore # noqa
from mquery.models.job import Job  # type: ignore # noqa
from mquery.models.jobdataset import JobDelivery, JobDataset  # type: ignore # noqa
from mquery.models.match import Match  # type: ignore # noqa
from mquery.models import yarax as _yarax  # type: ignore # noqa
from mquery.models import livehunt as _livehunt  # type: ignore # noqa
from mquery.models import huntrange as _huntrange  # type: ignore # noqa
from mquery.models import webhook as _webhook  # type: ignore # noqa
from mquery.models import library as _library  # type: ignore # noqa


target_metadata = SQLModel.metadata


if (
    context.config.config_file_name is not None
    and context.config.attributes.get("configure_logger", True)
):
    fileConfig(context.config.config_file_name)


def run_migrations_online() -> None:
    # NullPool: closing the connection really closes it, which is what
    # releases the lock below.
    connectable = create_engine(
        app_config.database.url,
        connect_args=database_connect_args(),
        poolclass=NullPool,
    )
    with connectable.connect() as connection:
        # Every web server upgrades the schema when it starts. The lock
        # makes a second one wait for the first and then find nothing to
        # do. It is a session lock because some migrations commit midway.
        connection.execute(text("SELECT pg_advisory_lock(4823190)"))
        # SQLAlchemy 2 opened a transaction for that, and Alembic would
        # then never commit the migrations. The lock outlives it.
        connection.commit()
        context.configure(
            connection=connection, target_metadata=target_metadata
        )
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
