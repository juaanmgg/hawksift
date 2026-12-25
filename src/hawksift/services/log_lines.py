"""Recognition of the log formats HawkSift trusts to tell who did something.

Log lines mix what the program writes with what the client sends (user names, paths,
disconnect messages), and the client can write an IP too. So a line is matched whole
against the exact formats of sshd, the Apache/Nginx access log and their error logs, and
the IP is taken from the position where the program writes it. A line in another format,
or one that can be read in two ways, has no source IP: it must never lead to a block.
"""

import re
from dataclasses import dataclass
from enum import Enum

from hawksift.services.whitelist import normalize_ip


class LineKind(Enum):
    """What a recognized line says."""

    SSH_FAILURE = "ssh_failure"
    SSH_SUCCESS = "ssh_success"
    SSH_OTHER = "ssh_other"
    WEB = "web"


@dataclass(frozen=True)
class ParsedLine:
    """Source IP (canonical form), kind and, for SSH authentication, the user."""

    ip: str
    kind: LineKind
    user: str | None = None


# "Dec  2 10:12:32 host sshd[1]: " or "2026-12-02T10:12:32+01:00 host sshd-session[1]: ".
# A line without prefix is accepted: the client does not control how a line starts.
_SSHD_PREFIX = re.compile(
    r"(?:(?:[A-Z][a-z]{2} +\d+ [\d:.]+|\d{4}-\d\d-\d\dT\S+) \S+ (?:\w+\.\w+ )?)?sshd(?:-\w+)?(?:\[\d+\])?: "
)
_REPEATED = re.compile(r"message repeated \d+ times: \[ (.*)\]")

_PEER = r"(?P<ip>\S+) port \d+"
_USER = r"(?:invalid user )?(?P<user>.*)"
_PREAUTH = r"(?: \[preauth\])?"
_AUTH_METHOD = r"(?:password|publickey|keyboard-interactive\S*)"

# The client's text is only on one side of the IP and the other side is anchored to the
# start or the end of the message, so each of these has a single reading.
_SSHD_FORMATS: tuple[tuple[re.Pattern[str], LineKind], ...] = tuple(
    (re.compile(pattern), kind)
    for pattern, kind in (
        (rf"Failed {_AUTH_METHOD} for {_USER} from {_PEER}(?: ssh2)?", LineKind.SSH_FAILURE),
        (rf"Invalid user (?P<user>.*) from {_PEER}", LineKind.SSH_FAILURE),
        (rf"Accepted \S+ for (?P<user>.*) from {_PEER}(?: ssh2)?", LineKind.SSH_SUCCESS),
        (rf"Failed \S+ for .* from {_PEER}(?: ssh2)?", LineKind.SSH_OTHER),
        (
            r"(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) "
            rf"(?:(?:invalid |authenticating )?user .* )?{_PEER}"
            rf"(?:: Too many authentication failures)?{_PREAUTH}",
            LineKind.SSH_OTHER,
        ),
        (
            r"(?:error: )?maximum authentication attempts exceeded for .* "
            rf"from {_PEER} ssh2{_PREAUTH}",
            LineKind.SSH_OTHER,
        ),
        (rf"(?:error: )?Received disconnect from {_PEER}:.*", LineKind.SSH_OTHER),
        (rf"Unable to negotiate with {_PEER}: .*", LineKind.SSH_OTHER),
        (rf"banner exchange: Connection from {_PEER}: .*", LineKind.SSH_OTHER),
        (
            r"pam_unix\(sshd:auth\): authentication failure; .*"
            r"tty=ssh ruser= rhost=(?P<ip>\S+)(?: +user=\S*)?",
            LineKind.SSH_OTHER,
        ),
    )
)
# With a key, sshd adds its details at the end, and a certificate's ID is client text: the
# IP can then be in the middle of two client texts.
_SSHD_KEY = re.compile(rf"(?P<result>Failed|Accepted) \S+ for {_USER} from {_PEER} ssh2: .*")
_SSHD_KEY_PEER = re.compile(r"(?= from (\S+) port \d+ ssh2: )")

# "IP - user [date] "request"", optionally after Apache's "vhost:port". The "-" is the
# identd field: demanding it rejects formats that start with the Host header.
_ACCESS = re.compile(r"(?:\S+:\d+ )?(?P<ip>\S+) - .*?\[\d{2}/[A-Z][a-z]{2}/\d{4}:[^\]]*\] \".*")
_ACCESS_WITHOUT_VHOST = re.compile(_ACCESS.pattern.removeprefix(r"(?:\S+:\d+ )?"))

# The first "[client ...]" is Apache's; IPv6 without brackets is not told from its port.
_APACHE_ERROR = re.compile(
    r"(?:\[(?!client )[^\]]*\] )+(?:\(\d+\)[^\[]*: )?"
    r"\[client (?:(?P<ip>\d+\.\d+\.\d+\.\d+)(?::\d+)?|\[(?P<ip6>[^\]]+)\](?::\d+)?)\] .*"
)
_NGINX_ERROR = re.compile(r"\d{4}/\d\d/\d\d [\d:]{8} \[\w+\] \d+#\d+: .*")
_NGINX_CLIENT = re.compile(r"client: ([^\s,]+)")


def _parsed(address: str | None, kind: LineKind, user: str | None = None) -> ParsedLine | None:
    ip = normalize_ip((address or "").removeprefix("[").removesuffix("]"))
    return None if ip is None else ParsedLine(str(ip), kind, user)


def _parse_sshd(message: str) -> ParsedLine | None:
    if repeated := _REPEATED.fullmatch(message):
        message = repeated.group(1)
    if key := _SSHD_KEY.fullmatch(message):
        if len(set(_SSHD_KEY_PEER.findall(message))) != 1:
            return None
        failed = key["result"] == "Failed"
        kind = LineKind.SSH_FAILURE if failed else LineKind.SSH_SUCCESS
        return _parsed(key["ip"], kind, key["user"])
    for pattern, kind in _SSHD_FORMATS:
        if match := pattern.fullmatch(message):
            return _parsed(match["ip"], kind, match.groupdict().get("user"))
    return None


def _parse_web(line: str) -> ParsedLine | None:
    for pattern in (_ACCESS_WITHOUT_VHOST, _ACCESS):
        match = pattern.fullmatch(line)
        if match and (parsed := _parsed(match["ip"], LineKind.WEB)):
            return parsed
    if match := _APACHE_ERROR.fullmatch(line):
        return _parsed(match["ip"] or match["ip6"], LineKind.WEB)
    if _NGINX_ERROR.fullmatch(line):
        clients = _NGINX_CLIENT.findall(line)
        if len(clients) == 1:
            return _parsed(clients[0], LineKind.WEB)
    return None


def parse_line(line: str) -> ParsedLine | None:
    """Source IP and kind of a line, or ``None`` if its format is unknown or ambiguous."""
    line = line.strip()
    prefix = _SSHD_PREFIX.match(line)
    if prefix:
        return _parse_sshd(line[prefix.end() :])
    return _parse_web(line) or _parse_sshd(line)
