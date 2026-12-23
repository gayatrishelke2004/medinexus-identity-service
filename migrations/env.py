from alembic import context
from sqlalchemy import create_engine, text

from app.config import get_settings

SCHEMA = "identity"

engine = create_engine(context.config.attributes.get("url") or get_settings().sqlalchemy_url("psycopg"))
with engine.begin() as connection:
    # Two replicas may start a migration together; the second one waits and finds nothing to do.
    connection.execute(text("SELECT pg_advisory_xact_lock(7300)"))
    # The version table lives in our schema, since other services may share the database.
    connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))
    context.configure(
        connection=connection,
        target_metadata=None,  # migrations are written by hand as SQL, from contracts/db/identity.sql
        version_table_schema=SCHEMA,
    )
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
