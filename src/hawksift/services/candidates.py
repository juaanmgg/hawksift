"""Selection of the IPs to analyze in each cycle of the sliding window."""

import logging
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from hawksift.adapters.database import DatabaseManager
from hawksift.services.attempts import MAX_FORGIVEN_ATTEMPTS, count_attempts, count_guesses
from hawksift.services.log_lines import LineKind, ParsedLine, parse_line
from hawksift.services.whitelist import Whitelist

LOGGER = logging.getLogger(__name__)

LOGIN_GRACE = 30.0
_RETRY_SECONDS = 60.0


@dataclass
class _Waiting:
    """An IP that may be a person about to get the password right."""

    user: str | None
    lines: list[str]
    attempts: int
    since: float
    updated: float
    ready_at: float | None = None  # when the wait ended
    unseen: list[ParsedLine] = field(default_factory=list)  # failures since the last analysis


class CandidateSelector:
    """Filters the window so IPs already handled are not resent to the analyzer.

    Excludes whitelisted IPs (so no LLM quota is spent on them; the analyzer checks
    them again as defense in depth), those with an active block in the database and
    those sent less than ``cooldown_seconds`` ago (which covers simulation and dry-run
    modes, where nothing is left in the database).

    The threshold counts login attempts, not lines (see ``attempts``). If they are few and
    all for the same user, the IP waits ``login_grace_seconds`` after the last one (twice
    that at most), and a successful login ends the wait. Its lines are kept meanwhile, since
    they may leave the window, and until ``mark_sent`` confirms that they were analyzed (if
    the analysis fails, it is tried again for a minute).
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

    def observe(self, line: str) -> None:
        """Ends the wait of an IP whose user logs in (every line, not only suspicious ones)."""
        if not self._waiting or (parsed := parse_line(line)) is None:
            return
        waiting = self._waiting.get(parsed.ip)
        if waiting is None or waiting.ready_at is not None or waiting.user != parsed.user:
            return
        if parsed.kind is LineKind.SSH_FAILURE:
            waiting.unseen.append(parsed)
        elif parsed.kind is LineKind.SSH_SUCCESS:
            # Including the failures that have already left the window.
            seen = [found for kept in waiting.lines if (found := parse_line(kept)) is not None]
            if count_guesses([*seen, *waiting.unseen]) <= MAX_FORGIVEN_ATTEMPTS:
                del self._waiting[parsed.ip]

    def has_waiting(self) -> bool:
        """Whether an analysis is pending even if no line is left in the window."""
        return bool(self._waiting)

    def waiting_ips(self) -> list[str]:
        """IPs whose analysis would be lost if HawkSift stopped now."""
        return list(self._waiting)

    def _after_grace(self, ip: str, lines: Sequence[str], now: float) -> list[str] | None:
        """Lines to analyze, or ``None`` if the IP is below the threshold or must wait."""
        waiting = self._waiting.get(ip)
        if waiting is not None and waiting.ready_at is not None:
            if now - waiting.ready_at < _RETRY_SECONDS:
                return waiting.lines  # its analysis failed: try again
            LOGGER.warning("Gave up analyzing an IP after several failures", extra={"ip": ip})
            del self._waiting[ip]
            waiting = None
        merged = list(lines)
        if waiting is not None:
            kept = set(waiting.lines)
            merged = waiting.lines + [line for line in lines if line not in kept]
        parsed = [found for line in merged if (found := parse_line(line)) is not None]
        attempts = count_attempts(parsed)
        if waiting is None and attempts < self.threshold:
            return None
        users = {found.user for found in parsed if found.kind is LineKind.SSH_FAILURE}
        may_be_a_person = len(users) == 1 and count_guesses(parsed) < 2 * self.threshold
        if waiting is None:
            if not self.login_grace_seconds or not may_be_a_person:
                return merged
            self._waiting[ip] = _Waiting(users.pop(), merged, attempts, now, now)
            return None
        if attempts > waiting.attempts:
            waiting.updated = now
        waiting.lines, waiting.attempts = merged, attempts
        waiting.unseen.clear()
        if (
            may_be_a_person
            and now - waiting.updated < self.login_grace_seconds
            and now - waiting.since < 2 * self.login_grace_seconds
        ):
            return None
        waiting.ready_at = now
        return merged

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
        if min_lines is not None:
            for ip, logs in grouped.items():
                if len(logs) >= min_lines and not self._is_exempt(ip, now):
                    selected[ip] = list(logs)
            return selected
        for ip in dict.fromkeys([*grouped, *self._waiting]):
            if self._is_exempt(ip, now):
                self._waiting.pop(ip, None)
            elif lines := self._after_grace(ip, grouped.get(ip, ()), now):
                selected[ip] = lines
        return selected

    def mark_sent(self, ips: Iterable[str]) -> None:
        """Starts the cooldown of the IPs sent to the analyzer."""
        now = self._clock()
        for ip in ips:
            self._last_sent[ip] = now
            self._waiting.pop(ip, None)
