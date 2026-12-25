"""Collection of suspicious lines grouped by source IP."""

import logging
import re
from collections import defaultdict
from collections.abc import Callable, Iterable

from hawksift.services.attempts import MAX_FORGIVEN_ATTEMPTS, count_attempts
from hawksift.services.log_lines import LineKind, ParsedLine, parse_line
from hawksift.services.whitelist import normalize_ip

LOGGER = logging.getLogger(__name__)

# 403/404 only count as error text or as the status code that follows the request in
# an access log (``"GET /x HTTP/1.1" 404 196``); that way a 200 whose body is 404
# bytes long (``"GET / HTTP/1.1" 200 404``) is not collected.
WEB_ERROR_PATTERN = r'403 forbidden|404 not found|"\s(?:403|404)\s'

SUSPICIOUS_KEYWORDS = re.compile(
    rf"failed|invalid|error|unauthorized|denied|{WEB_ERROR_PATTERN}", re.IGNORECASE
)

_POSSIBLE_IP = re.compile(
    r"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}|(?<![0-9a-fA-F:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,8}"
)


def extract_source_ip(line: str) -> str | None:
    """Source IP of a line in a known format, or ``None`` (see ``log_lines``)."""
    parsed = parse_line(line)
    return None if parsed is None else parsed.ip


def _mentions_an_ip(line: str) -> bool:
    return any(normalize_ip(text) is not None for text in _POSSIBLE_IP.findall(line))


class UnknownFormatNotice:
    """Warns once that there are suspicious lines HawkSift cannot attribute to an IP."""

    def __init__(self) -> None:
        self._given = False

    def __call__(self, _line: str) -> None:
        if self._given:
            return
        self._given = True
        LOGGER.warning(
            "Some suspicious lines are not analyzed: their format is unknown or ambiguous, so "
            "their IP cannot be trusted. Known formats: sshd through syslog or the journal, "
            "Apache/Nginx access logs and the Apache error log"
        )


class _Evidence:
    """Suspicious lines of one IP, which a successful login can forgive."""

    def __init__(self) -> None:
        self.lines: dict[int, str] = {}  # by order of arrival
        self._next = 0
        # Since the last login of each user: their failures and where those lines are.
        self._failures: dict[str | None, list[tuple[int, ParsedLine]]] = defaultdict(list)
        # Of each connection (port): the users that failed and the lines that name none.
        self._users: dict[str | None, set[str | None]] = defaultdict(set)
        self._others: dict[str | None, list[int]] = defaultdict(list)

    def add(self, parsed: ParsedLine, line: str) -> None:
        self.lines[self._next] = line
        if parsed.kind is LineKind.SSH_FAILURE:
            self._failures[parsed.user].append((self._next, parsed))
            self._users[parsed.port].add(parsed.user)
        elif parsed.port is not None:
            self._others[parsed.port].append(self._next)
        self._next += 1

    def forgive(self, user: str | None) -> None:
        """Removes the failures of ``user``, unless they are too many attempts."""
        failures = self._failures.pop(user, [])
        if count_attempts(parsed for _, parsed in failures) > MAX_FORGIVEN_ATTEMPTS:
            return
        for index, _ in failures:
            del self.lines[index]
        for port in {parsed.port for _, parsed in failures}:
            self._users[port].discard(user)
            if not self._users[port]:
                for index in self._others.pop(port, []):
                    del self.lines[index]


def collect_suspicious_logs(
    lines: Iterable[str], on_unknown: Callable[[str], None] | None = None
) -> dict[str, list[str]]:
    """Groups by source IP the lines that contain suspicious keywords.

    ``on_unknown`` receives each suspicious line that mentions an IP but has no source IP
    that can be trusted; those lines are left out. So are a user's few failures before a
    successful login from the same IP.
    """
    grouped: dict[str, _Evidence] = defaultdict(_Evidence)
    for line in lines:
        suspicious = SUSPICIOUS_KEYWORDS.search(line)
        if not suspicious and "Accepted " not in line:
            continue
        parsed = parse_line(line)
        if parsed is None:
            if suspicious and on_unknown is not None and _mentions_an_ip(line):
                on_unknown(line)
        elif parsed.kind is LineKind.SSH_SUCCESS:
            grouped[parsed.ip].forgive(parsed.user)
        elif suspicious:
            grouped[parsed.ip].add(parsed, line.strip())
    return {ip: list(found.lines.values()) for ip, found in grouped.items() if found.lines}
