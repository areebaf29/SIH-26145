"""Run NexGuard migrations with the configured PostgreSQL URL."""

from alembic import context

from nexguard.config import Settings
from nexguard.database import database_engine, metadata, postgres_url

settings = Settings()
if settings.database_url is None:
    raise ValueError("set NEXGUARD_DATABASE_URL before running migrations")
url = postgres_url(settings.database_url.get_secret_value())

if context.is_offline_mode():
    context.configure(dialect_name=url.get_backend_name(), target_metadata=metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = database_engine(url)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
