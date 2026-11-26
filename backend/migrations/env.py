from alembic import context

from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_engine
from app.models import comparison as _comparison
from app.models import inventory as _inventory  # Register inventory tables on Base.metadata.
from app.models import investigation as _investigation
from app.models import monitoring as _monitoring
from app.models import risk as _risk
from app.models import vulnerabilities as _vulnerabilities

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=get_settings().database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    with get_engine().connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
