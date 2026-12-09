"""Live progress of a running scan.

Progress is estimated from steps that have actually finished: each service
and region listed, then each check evaluated. It isn't a time estimate.
"""

import threading
import time
from collections.abc import Callable
from typing import Any

# Share of the bar each phase covers, as (start, end) percentages
PHASE_RANGES = {
    "queued": (0, 0),
    "connecting": (0, 5),
    "discovering": (5, 80),
    "evaluating": (80, 95),
    "saving": (95, 99),
}

COUNTS = ("scopesDone", "scopesTotal", "resources", "checksDone", "checksTotal", "findings")


def percent(progress: dict[str, Any]) -> int:
    start, end = PHASE_RANGES.get(progress.get("phase", "queued"), (0, 0))
    done, total = 0, 0
    if progress.get("phase") == "discovering":
        done, total = progress.get("scopesDone") or 0, progress.get("scopesTotal") or 0
    elif progress.get("phase") == "evaluating":
        done, total = progress.get("checksDone") or 0, progress.get("checksTotal") or 0
    share = min(done / total, 1) if total else 0
    return int(start + (end - start) * share)


class ProgressReporter:
    """Collects progress from any thread and saves it at most once a second."""

    def __init__(self, save: Callable[[dict[str, Any]], None], min_interval: float = 1.0):
        self._save, self._min_interval = save, min_interval
        self._state: dict[str, Any] = {"phase": "connecting"}
        self._lock = threading.Lock()
        self._last_saved = 0.0

    def update(self, *, force: bool = False, add: dict[str, int] | None = None, **values) -> None:
        with self._lock:
            self._state.update(values)
            for key, amount in (add or {}).items():
                self._state[key] = self._state.get(key, 0) + amount
            now = time.monotonic()
            if force or now - self._last_saved >= self._min_interval:
                self._last_saved = now
                self._save(dict(self._state))

    @property
    def state(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)


class NullReporter(ProgressReporter):
    """For callers that don't need progress, such as tests."""

    def __init__(self) -> None:
        super().__init__(lambda _: None)
