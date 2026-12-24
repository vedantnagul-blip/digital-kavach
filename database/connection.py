"""SQLite connection management. Modular: replace create_engine() to upgrade."""
from __future__ import annotations
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from config.settings import SETTINGS
from database.models import Base


def _engine():
    eng = create_engine(f"sqlite:///{SETTINGS.resolved_db_path()}", future=True,
                        connect_args={"check_same_thread": False})

    @event.listens_for(eng, "connect")
    def _pragma(dbapi_conn, _rec):                       # noqa: ANN001
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()
    return eng


ENGINE = _engine()
SessionLocal = sessionmaker(bind=ENGINE, expire_on_commit=False, future=True)


def init_db() -> list[str]:
    Base.metadata.create_all(ENGINE)
    return sorted(Base.metadata.tables)


@contextmanager
def get_session() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()
