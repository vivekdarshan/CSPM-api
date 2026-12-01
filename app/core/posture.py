"""Posture score. Matches computePostureScore in the frontend."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.schemas import SeverityCounts
from app.models import Finding

WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 0.5, "informational": 0}
HALF_POINT = 60  # the weighted total at which the score is 50

OPEN_STATUSES = ("open", "in_progress")


def open_counts(db: Session) -> SeverityCounts:
    """Open findings by severity, for the session's tenant."""
    rows = db.execute(
        select(Finding.severity, func.count())
        .where(Finding.status.in_(OPEN_STATUSES))
        .group_by(Finding.severity)
    )
    return SeverityCounts(**{severity: count for severity, count in rows})


def score(counts: SeverityCounts) -> int:
    total = sum(getattr(counts, severity) * weight for severity, weight in WEIGHTS.items())
    # Rounds halves up, like JavaScript's Math.round
    return int(100 * HALF_POINT / (HALF_POINT + total) + 0.5)
