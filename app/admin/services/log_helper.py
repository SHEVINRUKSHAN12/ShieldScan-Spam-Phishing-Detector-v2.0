"""Admin panel helpers."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from app.extensions import db
from app.models import SystemLog

logger = logging.getLogger(__name__)


def write_system_log(
    level: str,
    category: str,
    message: str,
    details: dict | str | None = None,
) -> None:
    """Persist a structured log entry."""
    payload = details
    if isinstance(details, dict):
        payload = json.dumps(details)
    try:
        db.session.add(
            SystemLog(
                level=level.upper(),
                category=category,
                message=message[:2000],
                details=payload,
            )
        )
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        logger.warning("Failed to write system log: %s", exc)


def utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
