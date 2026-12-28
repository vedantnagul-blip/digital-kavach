from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from database.models import Base, PredictionLog
from scripts.prune_prediction_logs import prune_prediction_logs


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'retention.sqlite3'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def test_retention_preview_does_not_delete_rows(session):
    now = datetime.now(UTC)
    session.add_all(
        [
            PredictionLog(
                input_type="message", verdict="SAFE", created_at=now - timedelta(days=120)
            ),
            PredictionLog(input_type="url", verdict="SCAM", created_at=now - timedelta(days=10)),
        ]
    )
    session.commit()

    count = prune_prediction_logs(session, older_than_days=90, apply=False, now=now)

    assert count == 1
    assert len(session.scalars(select(PredictionLog)).all()) == 2


def test_retention_apply_deletes_only_expired_rows(session):
    now = datetime.now(UTC)
    session.add_all(
        [
            PredictionLog(
                input_type="message", verdict="SAFE", created_at=now - timedelta(days=120)
            ),
            PredictionLog(input_type="url", verdict="SCAM", created_at=now - timedelta(days=10)),
        ]
    )
    session.commit()

    count = prune_prediction_logs(session, older_than_days=90, apply=True, now=now)

    remaining = session.scalars(select(PredictionLog)).all()
    assert count == 1
    assert len(remaining) == 1
    assert remaining[0].input_type == "url"


@pytest.mark.parametrize("days", [0, -1, 3651, True, 1.5])
def test_retention_rejects_invalid_period(session, days):
    with pytest.raises((TypeError, ValueError)):
        prune_prediction_logs(session, older_than_days=days, now=datetime.now(UTC))


def test_retention_requires_timezone_aware_clock(session):
    with pytest.raises(ValueError, match="timezone-aware"):
        prune_prediction_logs(session, now=datetime(2026, 1, 1))
