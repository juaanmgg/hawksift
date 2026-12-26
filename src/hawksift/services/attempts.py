"""Counts login attempts instead of log lines.

sshd writes several lines about one attempt ("Invalid user", "Failed password" and
"Connection closed"), so counting lines punishes a person who mistypes a name once.
"""

from collections import OrderedDict
from collections.abc import Iterable

from hawksift.services.log_lines import LineKind, ParsedLine

# A login that succeeds after this many guesses of the same user, or fewer, is a person who
# got the password wrong. sshd allows six per connection by default.
MAX_FORGIVEN_ATTEMPTS = 5

_MAX_CONNECTIONS = 64


class AttemptCounter:
    """Counts the attempts of one IP, line by line.

    - Each failed password (or keyboard-interactive answer) is one attempt.
    - A connection with no failed password counts once, however many lines it writes: an SSH
      agent offers every key it has. A connection is a port and a user, because sshd does
      not let the user change and the client can use the same port again.
    - Outside SSH, each line is one event.
    """

    def __init__(self) -> None:
        # True while only the connection's minimum of one has been counted. The user is
        # ``None`` for the port itself, whoever the user is.
        self._connections: OrderedDict[tuple[str, str | None], bool] = OrderedDict()

    def add(self, parsed: ParsedLine) -> int:
        """Number of new attempts that this line adds."""
        if parsed.kind is LineKind.WEB:
            return 1
        if parsed.port is None:
            return 0
        failure = parsed.kind is LineKind.SSH_FAILURE
        key = (parsed.port, parsed.user if failure else None)
        only_minimum = self._connections.get(key)
        typed = failure and parsed.method not in (None, "publickey")
        if typed:
            new = parsed.times - 1 if only_minimum else parsed.times
        else:
            new = 1 if only_minimum is None else 0
        self._remember(key, not typed and only_minimum is not False)
        if failure:
            self._remember((parsed.port, None), False)
        return new

    def _remember(self, key: tuple[str, str | None], only_minimum: bool) -> None:
        self._connections[key] = only_minimum
        self._connections.move_to_end(key)
        if len(self._connections) > _MAX_CONNECTIONS:
            self._connections.popitem(last=False)


def count_attempts(lines: Iterable[ParsedLine]) -> int:
    """Attempts (or web events) that the lines of one IP amount to."""
    counter = AttemptCounter()
    return sum(counter.add(parsed) for parsed in lines)


def is_key(parsed: ParsedLine) -> bool:
    """Whether the line is about a wrong key, which nobody can guess by trying."""
    return parsed.method == "publickey"


def count_guesses(lines: Iterable[ParsedLine]) -> int:
    """Failed SSH attempts without the wrong keys: an agent offers all the ones it has."""
    return count_attempts(
        parsed for parsed in lines if parsed.kind is LineKind.SSH_FAILURE and not is_key(parsed)
    )
