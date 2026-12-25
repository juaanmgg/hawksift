"""Selection of the IPs to analyze in each cycle of the sliding window."""

import logging
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from hawksift.adapters.database import DatabaseManager
from hawksift.services.attempts import count_attempts
from hawksift.services.log_lines import LineKind, parse_line
from hawksift.services.whitelist import Whitelist

LOGGER = logging.getLogger(__name__)

MAX_LOGIN_GRACE = 30.0


def login_grace(window_seconds: float) -> float:
    """Seconds to wait for a successful login: 30, or less with a short window.

    The last failure must still be in the window when the wait ends (an analysis runs every
    10 s at most), so with windows of 30 s or less there is no wait.
    """
    return min(MAX_LOGIN_GRACE, max(0.0, window_seconds - 30))


@dataclass
class _Waiting:
    """An IP that may be a person about to get the password right."""

    lines: list[str]
    attempts: int
    last_failure: str
    since: float
    updated: float


class CandidateSelector:
    """Filters the window so IPs already handled are not resent to the analyzer.

    Excludes whitelisted IPs (so no LLM quota is spent on them; the analyzer checks
    them again as defense in depth), those with an active block in the database and
    those sent less than ``cooldown_seconds`` ago (which covers simulation and dry-run
    modes, where nothing is left in the database).

    The threshold counts login attempts, not lines (see ``attempts``). If they are few and
    all for the same user, the IP waits ``login_grace_seconds`` after the last one (twice
    that at most): the collector leaves out those failures if the login succeeds.
    """

    def __init__(
        self,
        database: DatabaseManager,
        threshold: int,
        cooldown_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        whitelist: Whitelist | None = None,
        login_grace_seconds: float = 0.0,
    ) -> None:
        if threshold <= 0:
            raise ValueError("threshold must be positive")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        self.database = database
        self.threshold = threshold
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock
        self.whitelist = whitelist if whitelist is not None else Whitelist()
        self.login_grace_seconds = login_grace_seconds
        self._last_sent: dict[str, float] = {}
        self._waiting: dict[str, _Waiting] = {}

    def _in_cooldown(self, ip: str, now: float) -> bool:
        sent_at = self._last_sent.get(ip)
        return sent_at is not None and now - sent_at < self.cooldown_seconds

    def _purge_expired(self, now: float) -> None:
        expired = [
            ip for ip, sent_at in self._last_sent.items() if now - sent_at >= self.cooldown_seconds
        ]
        for ip in expired:
            del self._last_sent[ip]

    def _is_exempt(self, ip: str, now: float) -> bool:
        if ip in self.whitelist:
            LOGGER.debug("Whitelisted IP, not sent to the analyzer", extra={"ip": ip})
            return True
        if self._in_cooldown(ip, now):
            LOGGER.debug("IP in cooldown, not resent", extra={"ip": ip})
            return True
        if self.database.is_actively_blocked(ip):
            LOGGER.debug("IP with an active block, not resent", extra={"ip": ip})
            return True
        return False

    def _after_grace(self, ip: str, lines: Sequence[str], now: float) -> list[str] | None:
        """Lines to analyze, or ``None`` if the IP is below the threshold or must wait."""
        parsed = [found for line in lines if (found := parse_line(line)) is not None]
        attempts = count_attempts(parsed)
        waiting = self._waiting.get(ip)
        if waiting is not None and waiting.last_failure not in lines:
            # The collector left it out: the login succeeded.
            del self._waiting[ip]
            waiting = None
        if waiting is None and attempts < self.threshold:
            return None
        failures = [
            line
            for line in lines
            if (found := parse_line(line)) is not None and found.kind is LineKind.SSH_FAILURE
        ]
        users = {found.user for found in parsed if found.kind is LineKind.SSH_FAILURE}
        if not self.login_grace_seconds or len(users) != 1 or attempts >= 2 * self.threshold:
            self._waiting.pop(ip, None)
            return list(lines)
        if waiting is None:
            waiting = _Waiting(list(lines), attempts, failures[-1], now, now)
            self._waiting[ip] = waiting
        elif failures[-1] != waiting.last_failure:
            waiting.last_failure, waiting.updated = failures[-1], now
        if attempts > waiting.attempts:
            waiting.lines, waiting.attempts = list(lines), attempts
        if (
            now - waiting.updated < self.login_grace_seconds
            and now - waiting.since < 2 * self.login_grace_seconds
        ):
            return None
        del self._waiting[ip]
        # Some of its attempts may have left the window during the wait.
        return waiting.lines

    def select(
        self, grouped: Mapping[str, Sequence[str]], min_lines: int | None = None
    ) -> dict[str, list[str]]:
        """Returns the IPs that pass the threshold and are neither blocked nor in cooldown.

        ``min_lines`` replaces the threshold and the wait: the long correlation has already
        decided which IPs to propose and only needs the other filters.
        """
        now = self._clock()
        self._purge_expired(now)
        selected: dict[str, list[str]] = {}
        if min_lines is None:
            for ip in [ip for ip in self._waiting if ip not in grouped]:
                del self._waiting[ip]
        for ip, logs in grouped.items():
            if min_lines is not None:
                if len(logs) >= min_lines and not self._is_exempt(ip, now):
                    selected[ip] = list(logs)
            elif not self._is_exempt(ip, now) and (lines := self._after_grace(ip, logs, now)):
                selected[ip] = lines
        return selected

    def mark_sent(self, ips: Iterable[str]) -> None:
        """Starts the cooldown of the IPs sent to the analyzer."""
        now = self._clock()
        for ip in ips:
            self._last_sent[ip] = now
