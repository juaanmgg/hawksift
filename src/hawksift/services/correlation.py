"""Long-term correlation: slow attacks per IP and distributed campaigns.

The sliding window only sees a few seconds: an IP that tries one password every few
minutes, or forty IPs that try one or two each, never reach the threshold. This service
watches every line over a long window and proposes those IPs to the analyzer, with a
context note made only of counts (nothing the attacker controls, such as the user name).

Everything is kept in memory with size limits: if HawkSift restarts, the counts start
from zero (v0.4 decision, see ``docs/decisions.md``).
"""

import logging
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TypeVar

from hawksift.services.attempts import MAX_FORGIVEN_ATTEMPTS, AttemptCounter, is_key
from hawksift.services.log_lines import LineKind, parse_line

LOGGER = logging.getLogger(__name__)

_T = TypeVar("_T")

# Memory limits: an exposed server sees thousands of IPs a day.
MAX_TRACKED_IPS = 50_000
MAX_SAMPLES_PER_IP = 20
MAX_USERS_PER_IP = 32
MAX_FAILURES_PER_IP = 1_000


@dataclass(frozen=True)
class LongTermFinding:
    """IP proposed by the long correlation, with samples and a context note."""

    lines: list[str]
    note: str


@dataclass
class _IpState:
    """Attempts (when and which user), sample lines (user and line) and last use of each user."""

    failures: deque[tuple[float, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_FAILURES_PER_IP)
    )
    samples: deque[tuple[str, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_SAMPLES_PER_IP)
    )
    # Lines about wrong keys, apart so that they never push the guesses out of the samples.
    key_samples: deque[tuple[str, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_SAMPLES_PER_IP)
    )
    users: dict[str, float] = field(default_factory=dict)
    # When each password or unknown user was tried, to tell a person from somebody guessing.
    guesses: deque[tuple[float, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_FAILURES_PER_IP)
    )
    counter: AttemptCounter = field(default_factory=AttemptCounter)

    def forgive(self, user: str) -> None:
        """Forgets the failures of ``user`` before a successful login, if they are few."""
        if sum(guessed == user for _, guessed in self.guesses) > MAX_FORGIVEN_ATTEMPTS:
            return
        kept = [entry for entry in self.failures if entry[1] != user]
        self.failures = deque(kept, maxlen=MAX_FAILURES_PER_IP)
        guesses = [entry for entry in self.guesses if entry[1] != user]
        self.guesses = deque(guesses, maxlen=MAX_FAILURES_PER_IP)
        samples = [entry for entry in self.samples if entry[0] != user]
        if samples or not self.guesses:  # otherwise the other users' lines were pushed out
            self.samples = deque(samples, maxlen=MAX_SAMPLES_PER_IP)
        keys = [entry for entry in self.key_samples if entry[0] != user]
        self.key_samples = deque(keys, maxlen=MAX_SAMPLES_PER_IP)
        self.users.pop(user, None)


def _hours(seconds: float) -> str:
    return f"{seconds / 3600:.1f}"


class LongTermCorrelator:
    """Counts SSH failures per IP and per target user over ``long_window_seconds``.

    - **Slow attack:** an IP with ``slow_threshold`` or more failed attempts within the
      window. A successful login forgives a few failures of the same user before it.
    - **Distributed campaign:** a user that ``campaign_min_ips`` or more distinct IPs fail
      against; all those IPs are candidates. Excluded are those that logged in
      successfully within the window (an administrator who mistypes once) and those that
      started failing less than ``grace_seconds`` ago, to give their successful login
      time to arrive.

    A proposed IP is not proposed again until the long window has passed.
    """

    def __init__(
        self,
        long_window_seconds: float,
        slow_threshold: int,
        campaign_min_ips: int,
        grace_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_ips: int = MAX_TRACKED_IPS,
    ) -> None:
        if long_window_seconds <= 0:
            raise ValueError("long_window_seconds must be positive")
        if slow_threshold <= 0 or campaign_min_ips <= 0 or max_ips <= 0:
            raise ValueError("slow_threshold, campaign_min_ips and max_ips must be positive")
        if grace_seconds < 0:
            raise ValueError("grace_seconds cannot be negative")
        self.long_window_seconds = long_window_seconds
        self.slow_threshold = slow_threshold
        self.campaign_min_ips = campaign_min_ips
        self.grace_seconds = grace_seconds
        self.max_ips = max_ips
        self._clock = clock
        self._states: OrderedDict[str, _IpState] = OrderedDict()
        self._successes: OrderedDict[str, float] = OrderedDict()
        self._reported: dict[str, float] = {}

    def observe(self, line: str) -> None:
        """Records a log line (every line, not only the suspicious ones)."""
        parsed = parse_line(line)
        if parsed is None:
            return
        ip = parsed.ip
        if parsed.kind is LineKind.SSH_SUCCESS:
            self._successes[ip] = self._clock()
            self._successes.move_to_end(ip)
            self._evict(self._successes)
            if state := self._states.get(ip):
                state.forgive(parsed.user or "")
            return
        if parsed.kind is not LineKind.SSH_FAILURE:
            return
        user = parsed.user or ""
        now = self._clock()
        state = self._states.get(ip)
        if state is None:
            state = self._states[ip] = _IpState()
        self._states.move_to_end(ip)
        for _ in range(min(state.counter.add(parsed), MAX_FAILURES_PER_IP)):
            state.failures.append((now, user))
        if is_key(parsed):
            state.key_samples.append((user, line.strip()))
        else:
            state.guesses.extend([(now, user)] * min(parsed.times, MAX_FAILURES_PER_IP))
            state.samples.append((user, line.strip()))
        if user in state.users or len(state.users) < MAX_USERS_PER_IP:
            state.users[user] = now
        self._evict(self._states)

    def _evict(self, entries: "OrderedDict[str, _T]") -> None:
        while len(entries) > self.max_ips:
            entries.popitem(last=False)

    def _prune(self, now: float) -> None:
        horizon = now - self.long_window_seconds
        for ip in list(self._states):
            state = self._states[ip]
            while state.failures and state.failures[0][0] < horizon:
                state.failures.popleft()
            while state.guesses and state.guesses[0][0] < horizon:
                state.guesses.popleft()
            state.users = {user: seen for user, seen in state.users.items() if seen >= horizon}
            if not state.failures:
                del self._states[ip]
        for ip in [ip for ip, seen in self._successes.items() if seen < horizon]:
            del self._successes[ip]
        for ip in [ip for ip, seen in self._reported.items() if seen <= horizon]:
            del self._reported[ip]

    def _campaign_users(self) -> dict[str, int]:
        """Users attacked by at least ``campaign_min_ips`` IPs without a successful login."""
        ips_by_user: dict[str, set[str]] = {}
        for ip, state in self._states.items():
            if ip in self._successes:
                continue
            for user in state.users:
                ips_by_user.setdefault(user, set()).add(ip)
        return {
            user: len(ips) for user, ips in ips_by_user.items() if len(ips) >= self.campaign_min_ips
        }

    def findings(self) -> dict[str, LongTermFinding]:
        """IPs the short window does not see, not yet proposed in this long window."""
        now = self._clock()
        self._prune(now)
        campaign = self._campaign_users()
        campaign_ips = {
            ip
            for ip, state in self._states.items()
            if ip not in self._successes and campaign.keys() & state.users.keys()
        }
        window = _hours(self.long_window_seconds)
        found: dict[str, LongTermFinding] = {}
        for ip, state in self._states.items():
            if ip in self._reported:
                continue
            notes = []
            count = len(state.failures)
            if count >= self.slow_threshold:
                span = state.failures[-1][0] - state.failures[0][0]
                every = span / max(count - 1, 1) / 60
                notes.append(
                    f"Slow pattern: {count} SSH authentication failures from this IP in "
                    f"{_hours(span)} h (one every {every:.0f} min on average)."
                )
            if ip in campaign_ips and now - state.failures[0][0] >= self.grace_seconds:
                size = max(campaign[user] for user in campaign.keys() & state.users.keys())
                notes.append(
                    f"Distributed campaign: {size} distinct IPs are failing against the same "
                    f"SSH users in the last {window} h; this IP is one of them "
                    f"({count} attempts)."
                )
            if notes:
                found[ip] = LongTermFinding(
                    [line for _, line in state.samples or state.key_samples], " ".join(notes)
                )
        return found

    def mark_reported(self, ips: Iterable[str]) -> None:
        """Does not propose these IPs again until the long window has passed."""
        now = self._clock()
        for ip in ips:
            self._reported[ip] = now
