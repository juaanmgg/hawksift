"""Collection of suspicious lines grouped by source IP."""

import logging
import re
from collections import defaultdict
from collections.abc import Callable, Iterable

from hawksift.services.log_lines import LineKind, parse_line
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


def collect_suspicious_logs(
    lines: Iterable[str], on_unknown: Callable[[str], None] | None = None
) -> dict[str, list[str]]:
    """Groups by source IP the lines that contain suspicious keywords.

    ``on_unknown`` receives each suspicious line that mentions an IP but has no source IP
    that can be trusted; those lines are left out.
    """
    grouped: dict[str, list[str]] = defaultdict(list)
    for line in lines:
        if not SUSPICIOUS_KEYWORDS.search(line):
            continue
        parsed = parse_line(line)
        if parsed is None:
            if on_unknown is not None and _mentions_an_ip(line):
                on_unknown(line)
        elif parsed.kind is not LineKind.SSH_SUCCESS:
            grouped[parsed.ip].append(line.strip())
    return dict(grouped)
