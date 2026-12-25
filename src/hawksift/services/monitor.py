"""Sliding window of lines and periodic triggering of the analysis."""

import logging
import time
from collections import deque
from collections.abc import Callable, Iterable

LOGGER = logging.getLogger(__name__)

DEFAULT_INTERVAL = 10.0


class WindowMonitor:
    """Keeps the lines of the last ``window_seconds`` and analyzes them every ``interval``.

    By default ``interval`` is 10 s, or half the window if that is shorter.

    ``tick()`` must also be called when no lines arrive (``LogTailer`` does it when it
    goes idle): otherwise an attack that arrives all at once followed by silence would
    never be analyzed.

    With an empty window there is no analysis, unless ``pending`` says that some IP from
    earlier is still waiting for one.

    A failing cycle is logged and does not stop monitoring: it is retried after
    ``interval`` with the lines still in the window.
    """

    def __init__(
        self,
        cycle: Callable[[Iterable[str]], object],
        window_seconds: float,
        interval: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        pending: Callable[[], bool] = lambda: False,
    ) -> None:
        if interval is None:
            # Every line must be analyzed before it leaves the window: with a fixed 10 s
            # interval, a shorter window never got to analyze anything.
            interval = min(DEFAULT_INTERVAL, window_seconds / 2)
        if window_seconds <= 0 or interval <= 0:
            raise ValueError("window_seconds and interval must be positive")
        if interval > window_seconds:
            raise ValueError("interval cannot exceed window_seconds")
        self._cycle = cycle
        self.window_seconds = window_seconds
        self.interval = interval
        self._clock = clock
        self._pending = pending
        self._recent: deque[tuple[float, str]] = deque()
        self._last_check = clock()

    def add_line(self, line: str) -> None:
        """Adds a line to the window and checks whether it is time to analyze."""
        self._recent.append((self._clock(), line))
        self.tick()

    def tick(self) -> None:
        """Drops lines outside the window and runs the analysis when it is due."""
        now = self._clock()
        while self._recent and now - self._recent[0][0] > self.window_seconds:
            self._recent.popleft()
        if now - self._last_check < self.interval:
            return
        self._last_check = now
        if not self._recent and not self._pending():
            return
        try:
            self._cycle([line for _, line in self._recent])
        except Exception:
            LOGGER.exception("Analysis cycle failed; monitoring continues")
            # Count from the end: a slow failing cycle would otherwise repeat without a pause.
            self._last_check = self._clock()
