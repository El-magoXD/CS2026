from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_URL = f"sqlite:///{PROJECT_ROOT / 'data' / 'server.sqlite3'}"


class Base(DeclarativeBase):
    pass


def create_database_engine(database_url: str | None = None) -> Engine:
    url = database_url or os.environ.get("CS2026_DATABASE_URL", DEFAULT_DATABASE_URL)
    if url.startswith("sqlite:///"):
        database_path = Path(url.removeprefix("sqlite:///"))
        if database_path != Path(":memory:"):
            database_path.parent.mkdir(parents=True, exist_ok=True)
        options: dict[str, object] = {"check_same_thread": False}
        if url.endswith(":memory:"):
            return create_engine(url, connect_args=options, poolclass=StaticPool)
        return create_engine(url, connect_args=options)
    return create_engine(url, pool_pre_ping=True, pool_recycle=1800)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def migrate_mfa_columns(engine: Engine) -> None:
    columns = {column["name"] for column in inspect(engine).get_columns("users")}
    with engine.begin() as connection:
        if "encrypted_totp_secret" not in columns:
            connection.execute(
                text("ALTER TABLE users ADD COLUMN encrypted_totp_secret BLOB")
            )
        if "totp_enabled" not in columns:
            connection.execute(
                text(
                    "ALTER TABLE users ADD COLUMN "
                    "totp_enabled BOOLEAN NOT NULL DEFAULT 0"
                )
            )
        if "totp_last_counter" not in columns:
            connection.execute(
                text("ALTER TABLE users ADD COLUMN totp_last_counter INTEGER")
            )


def get_session(factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    session = factory()
    try:
        yield session
    finally:
        session.close()
