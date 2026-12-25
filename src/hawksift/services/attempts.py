"""Counts login attempts instead of log lines.

sshd writes several lines about one attempt ("Invalid user", "Failed password" and
"Connection closed"), so counting lines punishes a person who mistypes a name once.
"""

from collections import OrderedDict
from collections.abc import Iterable

from hawksift.services.log_lines import LineKind, ParsedLine

# A login that succeeds after this many failures of the same user, or fewer, is a person
# who got the password wrong. sshd allows six per connection by default.
MAX_FORGIVEN_ATTEMPTS = 5

_MAX_CONNECTIONS = 256


class AttemptCounter:
    """Counts the attempts of one IP, line by line.

    - Each failed password (or keyboard-interactive answer) is one attempt.
    - A connection with no failed password counts once, however many lines it writes: an SSH
      agent offers every key it has.
    - Outside SSH, each line is one event.
    """

    def __init__(self) -> None:
        # Connections by port; True while only their single minimum has been counted.
        self._connections: OrderedDict[str, bool] = OrderedDict()

    def add(self, parsed: ParsedLine) -> int:
        """Number of new attempts that this line adds."""
        if parsed.kind is LineKind.WEB:
            return 1
        if parsed.port is None:
            return 0
        known = parsed.port in self._connections
        typed = parsed.kind is LineKind.SSH_FAILURE and parsed.method not in (None, "publickey")
        if not typed:
            if not known:
                self._remember(parsed.port, True)
            return 0 if known else 1
        already_counted = self._connections.get(parsed.port, False)
        self._remember(parsed.port, False)
        return parsed.times - 1 if already_counted else parsed.times

    def _remember(self, port: str, only_minimum: bool) -> None:
        self._connections[port] = only_minimum
        self._connections.move_to_end(port)
        if len(self._connections) > _MAX_CONNECTIONS:
            self._connections.popitem(last=False)


def count_attempts(lines: Iterable[ParsedLine]) -> int:
    """Attempts (or web events) that the lines of one IP amount to."""
    counter = AttemptCounter()
    return sum(counter.add(parsed) for parsed in lines)
