#!/usr/bin/env python3
"""Preview or delete prediction-log rows older than a retention period."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from database.connection import get_session
from database.models import PredictionLog


def prune_prediction_logs(session: Session, *, older_than_days: int = 90,
                          apply: bool = False, now: datetime | None = None) -> int:
    """Return the number of expired rows; delete only when apply=True."""
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int):
        raise TypeError("older_than_days must be an integer")
    if older_than_days < 1 or older_than_days > 3650:
        raise ValueError("older_than_days must be between 1 and 3650")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    cutoff = (current.astimezone(timezone.utc) - timedelta(days=older_than_days)).replace(tzinfo=None)
    count = int(session.scalar(
        select(func.count()).select_from(PredictionLog).where(PredictionLog.created_at < cutoff)
    ) or 0)
    if apply and count:
        session.execute(delete(PredictionLog).where(PredictionLog.created_at < cutoff))
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--older-than-days", type=int, default=90)
    parser.add_argument("--apply", action="store_true",
                        help="delete expired rows; without this flag, only preview the count")
    args = parser.parse_args()
    with get_session() as session:
        count = prune_prediction_logs(session, older_than_days=args.older_than_days,
                                      apply=args.apply)
    action = "deleted" if args.apply else "would delete"
    print(f"{count} prediction log row(s) {action}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
