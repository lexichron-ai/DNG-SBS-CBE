"""
Baseline Drift Detection — rolling-window suppression rate monitor.

Tracks the live suppression rate over a sliding observation window.  When the
rate drops below TARGET_SUPPRESSION_RATE for a sustained window of records, a
WARNING is emitted and the ``is_drifting`` flag is set, signalling that the
Static Data Baseline (SDB) may need re-seeding with newly dominant noise
patterns.
"""

from __future__ import annotations

import logging
from collections import deque

logger = logging.getLogger("cbe.drift")


class BaselineDriftMonitor:
    """
    Tracks suppression rate over a rolling observation window.

    Parameters
    ----------
    window_size : int
        Maximum number of classification results kept in the rolling window.
    threshold : float
        Minimum acceptable suppression rate (0–1).  Defaults to 0.75.
    min_observations : int
        Minimum records required in the window before drift is reported.
        Guards against false alarms during warm-up.
    """

    def __init__(
        self,
        window_size: int = 200,
        threshold: float = 0.75,
        min_observations: int = 50,
    ) -> None:
        self._window: deque[int] = deque(maxlen=window_size)
        self._threshold = threshold
        self._min_observations = min_observations
        self._alert_count: int = 0

    # ------------------------------------------------------------------
    # Feed
    # ------------------------------------------------------------------

    def record_classification(self, is_baseline: bool) -> None:
        """
        Feed a single classification result into the rolling window.

        Emits a WARNING log and increments ``alert_count`` whenever the
        window crosses the drift threshold.
        """
        self._window.append(1 if is_baseline else 0)
        if self.is_drifting:
            self._alert_count += 1
            logger.warning(
                "Baseline drift detected | current_rate=%.2f%% threshold=%.2f%% window=%d",
                (self.current_rate or 0) * 100,
                self._threshold * 100,
                len(self._window),
            )

    def record_batch(self, classifications: list[bool]) -> None:
        """Feed a list of boolean classification results."""
        for c in classifications:
            self.record_classification(c)

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def current_rate(self) -> float | None:
        """Suppression rate over the current window; None if window is empty."""
        if not self._window:
            return None
        return sum(self._window) / len(self._window)

    @property
    def is_drifting(self) -> bool:
        """
        True when the observation window is populated above the minimum threshold
        and the suppression rate has fallen below the configured target.
        """
        rate = self.current_rate
        return (
            rate is not None
            and len(self._window) >= self._min_observations
            and rate < self._threshold
        )

    @property
    def stats(self) -> dict:
        """Return a serialisable snapshot of the monitor's current state."""
        rate = self.current_rate
        return {
            "window_size": len(self._window),
            "suppression_rate": round(rate, 4) if rate is not None else None,
            "threshold": self._threshold,
            "is_drifting": self.is_drifting,
            "alert_count": self._alert_count,
        }

    # ------------------------------------------------------------------
    # Control
    # ------------------------------------------------------------------

    def reset(self) -> None:
        """Clear the rolling window and reset alert counter."""
        self._window.clear()
        self._alert_count = 0

    def __repr__(self) -> str:
        return (
            f"BaselineDriftMonitor("
            f"rate={self.current_rate}, "
            f"threshold={self._threshold}, "
            f"drifting={self.is_drifting})"
        )
