"""Recognition of the log formats HawkSift trusts to tell who did something.

Log lines mix what the program writes with what the client sends (user names, paths,
disconnect messages), and the client can write an IP too. So a line is matched whole
against the exact formats of sshd, the Apache/Nginx access log and the Apache error log,
and the IP is taken from the position where the program writes it. A line in another
format, or one that may have been cut short, has no source IP: it must never lead to a
block. Logs in which the client can also write line breaks are refused as a whole.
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
    """Source IP (canonical form), kind and, for SSH, what tells the attempts apart.

    ``port`` is the client's, which identifies the connection. ``method`` is only set in
    failed attempts. ``times`` is how often syslog says the message was repeated.
    """

    ip: str
    kind: LineKind
    user: str | None = None
    port: str | None = None
    method: str | None = None
    times: int = 1


class UnsafeLogError(RuntimeError):
    """The log is of a kind in which clients can write whole lines of their own."""


# "Dec  2 10:12:32 host sshd[1]: " or "2026-12-02T10:12:32+01:00 host sshd-session[1]: ".
_SSHD_PREFIX = re.compile(
    r"(?:(?:[A-Z][a-z]{2} +\d+ [\d:.]+|\d{4}-\d\d-\d\dT\S+) \S*[^\s:] (?:\w+\.\w+ )?)?"
    r"sshd(?:-\w+)?(?:\[\d+\])?: "
)
_REPEATED = re.compile(r"message repeated (\d{1,6}) times: \[ (.*)\]")

_PEER = r"(?P<ip>\S+) port (?P<port>\d+)"
# sshd cuts the user name at the first ":". The length limit matters: sshd cuts messages at
# 500 bytes (1024 before that) and some syslog daemons cut lines at 256, so a longer name
# could end the line in the client's text. No Linux account has a name this long.
_NAME = r"[^:]{0,64}"
_USER = rf"(?:invalid user )?(?P<user>{_NAME})"
_PREAUTH = r"(?: \[preauth\])?"
_AUTH_METHOD = r"(?P<method>password|publickey|keyboard-interactive\S*)"
# With a key, sshd adds its details; a certificate's ID in them is client text.
_KEY_DETAILS = r"(?: ssh2(?:: .*)?)?"

_SSHD_FORMATS: tuple[tuple[re.Pattern[str], LineKind], ...] = tuple(
    (re.compile(pattern), kind)
    for pattern, kind in (
        (rf"Failed {_AUTH_METHOD} for {_USER} from {_PEER}{_KEY_DETAILS}", LineKind.SSH_FAILURE),
        (rf"Invalid user (?P<user>{_NAME}) from {_PEER}", LineKind.SSH_FAILURE),
        (rf"Accepted \S+ for {_USER} from {_PEER}{_KEY_DETAILS}", LineKind.SSH_SUCCESS),
        (rf"Failed \S+ for {_USER} from {_PEER}{_KEY_DETAILS}", LineKind.SSH_OTHER),
        (
            r"(?:Connection (?:closed|reset) by|Disconnected from) "
            rf"(?:(?:invalid |authenticating )?user {_NAME} )?{_PEER}{_PREAUTH}",
            LineKind.SSH_OTHER,
        ),
        # The reason can carry another user name, cut at 100 bytes.
        (
            rf"Disconnecting (?:(?:invalid |authenticating )?user {_NAME} )?{_PEER}: .*",
            LineKind.SSH_OTHER,
        ),
        (
            rf"(?:error: )?maximum authentication attempts exceeded for {_USER} "
            rf"from {_PEER} ssh2{_PREAUTH}",
            LineKind.SSH_OTHER,
        ),
        (rf"(?:error: )?Received disconnect from {_PEER}:.*", LineKind.SSH_OTHER),
        (rf"Unable to negotiate with {_PEER}: .*", LineKind.SSH_OTHER),
        (rf"banner exchange: Connection from {_PEER}: .*", LineKind.SSH_OTHER),
        (
            r"pam_unix\(sshd:auth\): authentication failure; "
            r"logname=\S* uid=\d+ euid=\d+ tty=ssh ruser= rhost=(?P<ip>\S+)(?: +user=.*)?",
            LineKind.SSH_OTHER,
        ),
    )
)

# "IP - user [date] "request"", optionally after Apache's "vhost:port". Custom formats that
# start with something else, such as the Host header, are not supported.
_ACCESS = re.compile(r"(?:\S+:\d+ )?(?P<ip>\S+) - .*?\[\d{2}/[A-Z][a-z]{2}/\d{4}:[^\]]*\] \".*")
_ACCESS_WITHOUT_VHOST = re.compile(_ACCESS.pattern.removeprefix(r"(?:\S+:\d+ )?"))

# The first "[client ...]" is Apache's; IPv6 without brackets is not told from its port.
_APACHE_ERROR = re.compile(
    r"(?:\[(?!client )[^\]]*\] )+(?:\(\d+\)[^\[]*: )?"
    r"\[client (?:(?P<ip>\d+\.\d+\.\d+\.\d+)(?::\d+)?|\[(?P<ip6>[^\]]+)\](?::\d+)?)\] .*"
)

# Nginx does not escape line breaks in its error log, nor does sshd (up to 9.x at least)
# when it logs to a file or stderr, where its lines have no prefix.
_NGINX_ERROR = re.compile(r"\d{4}/\d\d/\d\d [\d:]{8} \[\w+\] \d+#\d+: ")
_SSHD_STDERR = re.compile(
    r"(?:Failed|Accepted) \S+ for |Invalid user |Connection (?:from|closed by|reset by) "
    r"|Disconnect(?:ed from|ing) |Received disconnect from |Server listening on "
    r"|Unable to negotiate with |banner exchange: "
)

# How the lines of each kind of log start; nothing sshd writes without prefix matches.
_SYSLOG_START = re.compile(
    r"[A-Z][a-z]{2} +\d+ [\d:.]+ |\d{4}-\d\d-\d\dT\S+ |sshd(?:-\w+)?(?:\[\d+\])?: "
)
_WEB_START = re.compile(r"\[|AH\d{5}: |(?:\S+:\d+ )?\S+ - .*?\[\d{2}/[A-Z][a-z]{2}/\d{4}:")
_NOT_A_MESSAGE = re.compile(r"\s|-- |$")  # journalctl indents the rest of a long message


def _source_ip(address: str | None) -> str | None:
    ip = normalize_ip((address or "").removeprefix("[").removesuffix("]"))
    return None if ip is None else str(ip)


def _parse_sshd(message: str) -> ParsedLine | None:
    times = 1
    if repeated := _REPEATED.fullmatch(message):
        times, message = int(repeated.group(1)), repeated.group(2)
    for pattern, kind in _SSHD_FORMATS:
        if match := pattern.fullmatch(message):
            ip = _source_ip(match["ip"])
            if ip is None:
                return None
            found = match.groupdict()
            return ParsedLine(
                ip, kind, found.get("user"), found.get("port"), found.get("method"), times
            )
    return None


def _parse_web(line: str) -> ParsedLine | None:
    for pattern in (_ACCESS_WITHOUT_VHOST, _ACCESS):
        match = pattern.fullmatch(line)
        if match and (ip := _source_ip(match["ip"])):
            return ParsedLine(ip, LineKind.WEB)
    match = _APACHE_ERROR.fullmatch(line)
    if match and (ip := _source_ip(match["ip"] or match["ip6"])):
        return ParsedLine(ip, LineKind.WEB)
    return None


def parse_line(line: str) -> ParsedLine | None:
    """Source IP and kind of a line, or ``None`` if its format is unknown."""
    line = line.rstrip()
    if prefix := _SSHD_PREFIX.match(line):
        return _parse_sshd(line[prefix.end() :])
    return _parse_web(line)


class LogSafetyCheck:
    """Raises ``UnsafeLogError`` if the log shows that clients can write whole lines in it.

    In such a log a forged line is identical to a real one, so no line of it can be used.
    The first line, which the program always starts, tells the kind of log; a usable line
    of another kind means that somebody else wrote it.
    """

    def __init__(self) -> None:
        self._log_kind: str | None = None

    def __call__(self, line: str) -> None:
        if _NGINX_ERROR.match(line):
            raise UnsafeLogError(
                "this is an Nginx error log, where clients can write whole lines; use the Nginx "
                "access log instead, which has the same 403 and 404 requests"
            )
        if _SSHD_STDERR.match(line):
            raise UnsafeLogError(
                "sshd writes this log directly (option -E or -e), and clients can write whole "
                "lines in it; let sshd log to syslog or the journal, its default"
            )
        if _NOT_A_MESSAGE.match(line):
            return
        kind = self._kind(line)
        if self._log_kind is None:
            self._log_kind = kind
        elif kind != self._log_kind and parse_line(line) is not None:
            raise UnsafeLogError(
                "it mixes lines of different kinds of log, so clients may be writing whole "
                "lines in it; use one log per program, or the journal. If this is an Apache "
                "error log that started with a loose message, start HawkSift again"
            )

    @staticmethod
    def _kind(line: str) -> str:
        if _SYSLOG_START.match(line):
            return "syslog"
        return "web" if _WEB_START.match(line) else "other"
