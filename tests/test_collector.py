"""Collection of suspicious lines and extraction of the source IP."""

import time
from unittest.mock import MagicMock

import pytest

from hawksift import cli
from hawksift.services.candidates import CandidateSelector
from hawksift.services.collector import (
    UnknownFormatNotice,
    collect_suspicious_logs,
    extract_source_ip,
)
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.log_lines import LogSafetyCheck, UnsafeLogError

AUTH_LOG = [
    "Dec  2 10:12:32 web01 sshd[1234]: Failed password for root from 203.0.113.45 port 54321 ssh2",
    "Dec  2 10:15:02 web01 sshd[1240]: Invalid user test from 198.51.100.22 port 49111",
    "Dec  2 10:16:00 web01 sshd[1250]: pam_unix(sshd:auth): authentication failure; "
    "logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.77  user=root",
    "Dec  2 10:17:00 web01 sshd[1260]: Accepted publickey for deploy from 203.0.113.1 port 5000 ssh2",
]

APACHE_COMBINED = [
    '203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" '
    '"Mozilla/5.0 (X11; Linux x86_64)"',
    '198.51.100.30 - - [02/Dec/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 403 199 "-" "curl/8.4.0"',
    '203.0.113.8 - - [02/Dec/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
    '2001:db8::7 - - [02/Dec/2026:10:00:03 +0000] "GET /.env HTTP/1.1" 404 196 "-" "zgrab/0.x"',
]

SSH_IPV6 = [
    "Dec  2 10:20:00 web01 sshd[1300]: Failed password for root from 2001:db8:abcd::42 "
    "port 50022 ssh2",
    "Dec  2 10:20:05 web01 sshd[1301]: Invalid user oracle from 2001:DB8:ABCD:0:0:0:0:42 "
    "port 50023",
]


def test_collects_auth_log_lines_by_source_ip() -> None:
    result = collect_suspicious_logs(AUTH_LOG)

    # The PAM line ("authentication failure") does not match the keywords: sshd already
    # logs "Failed password" for the same attempt and it is not counted twice.
    assert result == {
        "203.0.113.45": [AUTH_LOG[0]],
        "198.51.100.22": [AUTH_LOG[1]],
    }


def test_collects_apache_403_and_404_including_ipv6_clients() -> None:
    result = collect_suspicious_logs(APACHE_COMBINED)

    assert result == {
        "203.0.113.7": [APACHE_COMBINED[0]],
        "198.51.100.30": [APACHE_COMBINED[1]],
        "2001:db8::7": [APACHE_COMBINED[3]],
    }


def test_collects_ssh_from_ipv6_with_normalized_key() -> None:
    assert collect_suspicious_logs(SSH_IPV6) == {"2001:db8:abcd::42": SSH_IPV6}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # PAM key=value format
        (AUTH_LOG[2], "192.0.2.77"),
        # ::ffff: prefix of a mapped IPv4
        ("sshd: Failed password for root from ::ffff:203.0.113.99 port 1 ssh2", "203.0.113.99"),
        # Brackets, with and without a port
        ("sshd: Failed password for root from [2001:db8::9] port 22", "2001:db8::9"),
        # Not a format HawkSift knows: anyone may have written that IP
        ("Failed login from [2001:db8::9]:2222", None),
        ("Unauthorized access from 198.51.100.4.", None),
        ("ERROR: denied from 2001:db8::1, retrying", None),
        # Apache 2.4 error log: [client IP:port]
        ("[core:error] [pid 1] [client 203.0.113.12:51234] AH00126: Invalid URI", "203.0.113.12"),
        ("[Fri Dec 25 10:00:00 2026] [error] [client 203.0.113.12] denied", "203.0.113.12"),
        (
            "[core:error] [pid 1] (13)Permission denied: [client 203.0.113.12:51234] AH00035: x",
            "203.0.113.12",
        ),
        # A user name controlled by the attacker does not impersonate the real IP
        (
            "sshd: Failed password for invalid user x from 10.0.0.1 from 203.0.113.5 port 22 ssh2",
            "203.0.113.5",
        ),
        (
            "sshd: Connection closed by invalid user 10.0.0.1 203.0.113.66 port 4444 [preauth]",
            "203.0.113.66",
        ),
        # In an access log the first field wins even if the User-Agent contains "from IP"
        (
            '203.0.113.70 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1 "-" '
            '"bot from 10.0.0.1"',
            "203.0.113.70",
        ),
        ("sshd: Failed password for root from 999.1.1.1 port 22", None),
        ("sshd: Failed password for root", None),
        ("", None),
    ],
)
def test_extract_source_ip(line: str, expected: str | None) -> None:
    assert extract_source_ip(line) == expected


def test_keyword_match_is_case_insensitive_and_word_bounded() -> None:
    lines = [
        "[core:error] [client 203.0.113.20:1] FAILED to open the file",
        '203.0.113.21 - - [02/Dec/2026:10:00:00 +0000] "GET /image-4040.png HTTP/1.1" 200 1',
        '203.0.113.22 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 3',
    ]

    assert list(collect_suspicious_logs(lines)) == ["203.0.113.20"]


def test_200_response_with_404_byte_body_is_not_collected() -> None:
    ok_404_bytes = (
        '203.0.113.80 - - [02/Dec/2026:10:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 404 '
        '"-" "Mozilla/5.0"'
    )
    ok_403_bytes = (
        '203.0.113.81 - - [02/Dec/2026:10:00:01 +0000] "GET /a HTTP/1.1" 200 403 "-" "curl/8.4.0"'
    )

    assert collect_suspicious_logs([ok_404_bytes, ok_403_bytes]) == {}


@pytest.mark.parametrize(
    "line",
    [
        '203.0.113.82 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 0 "-" "-"',
        '203.0.113.82 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/2.0" 403 - "-" "-"',
        "[core:error] [client 203.0.113.82:5000] upstream returned 404 Not Found",
        "[core:error] [client 203.0.113.82:5000] 403 FORBIDDEN",
    ],
)
def test_403_404_status_and_text_are_collected(line: str) -> None:
    assert collect_suspicious_logs([line]) == {"203.0.113.82": [line]}


def test_heuristic_web_signature_fires_on_combined_access_logs() -> None:
    grouped = collect_suspicious_logs(APACHE_COMBINED)

    report = HeuristicFallbackAnalyzer().analyze(grouped)

    assert {str(threat.ip): threat.type for threat in report.threats} == {
        "203.0.113.7": "Web Scanner / Probing",
        "198.51.100.30": "Web Scanner / Probing",
        "2001:db8::7": "Web Scanner / Probing",
    }


def test_cli_cycle_uses_collector_for_ipv6_ssh() -> None:
    database = MagicMock()
    database.is_actively_blocked.return_value = False
    selector = CandidateSelector(database, threshold=2, cooldown_seconds=60)
    analyzer = MagicMock()

    cli.run_analysis_cycle(SSH_IPV6, selector, analyzer)

    analyzer.process.assert_called_once_with({"2001:db8:abcd::42": SSH_IPV6})


REAL = "203.0.113.66"
FORGED = "198.51.100.7"

# User names an attacker can send. sshd cuts them at the first ":" before logging them.
HOSTILE_USERS = [
    "jaun",
    "",
    "a  b",
    FORGED,
    f"from {FORGED}",
    f" from {FORGED} ",
    f"from {FORGED} port 22",
    f"x from {FORGED} port 22 ssh2",
    f"root {FORGED} port 22 [preauth]",
    f"invalid user root {FORGED} port 22",
    f"Accepted password for x from {FORGED} port 22 ssh2",
    f"x port 1 rhost={FORGED}",
]
SSHD_LINES = [
    "Invalid user {user} from {ip} port 4000",
    "Failed password for invalid user {user} from {ip} port 4000 ssh2",
    "Failed keyboard-interactive/pam for invalid user {user} from {ip} port 4000 ssh2",
    "Connection closed by invalid user {user} {ip} port 4000 [preauth]",
    "Connection reset by invalid user {user} {ip} port 4000 [preauth]",
    "Disconnected from invalid user {user} {ip} port 4000 [preauth]",
    "Disconnecting invalid user {user} {ip} port 4000: Too many authentication failures [preauth]",
    "Disconnecting invalid user {user} {ip} port 4000: Change of username or service not allowed: "
    "(,ssh-connection) -> (               198.51.100.7 port 22 [preauth]",
    "Disconnecting invalid user {user} {ip} port 4000: Change of username or service not allowed: "
    "(,   198.51.100.7 port 1: Too many authentication failures [preauth]",
    "Failed publickey for invalid user {user} from {ip} port 4000 ssh2: ED25519-CERT SHA256:abc "
    "ID x from 198.51.100.7 port 22 ssh2: (serial 0) CA ED25519 SHA256:def",
    "error: maximum authentication attempts exceeded for invalid user {user} from {ip} "
    "port 4000 ssh2 [preauth]",
]
SSHD_PREFIXES = [
    "Dec  2 10:12:32 web01 sshd[1234]: ",
    "2026-12-02T10:12:32.123456+01:00 web01 sshd-session[1234]: ",
    "Dec  2 10:12:32 web01 auth.info sshd[1234]: ",  # BusyBox (Alpine)
]


@pytest.mark.parametrize("user", HOSTILE_USERS)
@pytest.mark.parametrize("template", SSHD_LINES)
def test_ssh_user_name_never_chooses_the_source_ip(template: str, user: str) -> None:
    for prefix in SSHD_PREFIXES:
        for ip in (REAL, "2001:db8::66"):
            line = prefix + template.format(user=user, ip=ip)
            assert extract_source_ip(line) == ip, line
            assert collect_suspicious_logs([line]) == {ip: [line.strip()]}


@pytest.mark.parametrize(
    "line",
    [
        f"sshd[1]: Received disconnect from {REAL} port 4000:11: failed from {FORGED} port 22 ssh2",
        f"sshd[1]: error: Received disconnect from {REAL} port 4000:3: from {FORGED} [preauth]",
        f"sshd[1]: Unable to negotiate with {REAL} port 4000: no matching host key type found. "
        f"Their offer: invalid from {FORGED} port 22 [preauth]",
        f"sshd[1]: banner exchange: Connection from {REAL} port 4000: invalid format",
        f"sshd[1]: Connection closed by authenticating user root {REAL} port 4000 [preauth]",
        f"sshd[1]: Failed publickey for root from {REAL} port 4000 ssh2: ED25519 SHA256:abc",
        f"Dec  2 10:00:00 web01 sshd[1]: message repeated 2 times: [ Failed password for root "
        f"from {REAL} port 4000 ssh2]",
        f"[core:error] [pid 1:tid 2] [client {REAL}:5000] AH00128: File does not exist: "
        f"/var/www/x [client {FORGED}:1] from {FORGED} port 22",
        f'{REAL} - from {FORGED} [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1 "-" "-"',
        f'www.example.org:443 {REAL} - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 404 1',
    ],
)
def test_text_from_the_client_does_not_choose_the_source_ip(line: str) -> None:
    assert extract_source_ip(line) == REAL


@pytest.mark.parametrize(
    "line",
    [
        # Nginx writes the client's path before the IP and cuts the line at 2048 bytes.
        f'2026/12/02 10:00:00 [error] 1#1: *1 open() "/x, client: {FORGED}, server: _',
        # The user name is long enough for sshd or syslog to cut the line before the real IP.
        f"sshd[1]: Invalid user {'a' * 440} from {FORGED} port 22",
        f"sshd[1]: Failed password for invalid user {'a' * 120} from {FORGED} port 22 ssh2",
        # Text that sshd writes to a file or stderr has no prefix (see UnsafeLogError).
        f"Invalid user root from {FORGED} port 22",
        # The second line of a message in the journal is indented.
        f"      Dec  2 10:00:00 web01 sshd[1]: Invalid user root from {FORGED} port 22",
        # "$host $remote_addr - $remote_user [...]": the client chooses the Host header.
        f'{FORGED} {REAL} - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1',
        # Apache writes IPv6 without brackets: the port cannot be told from the address.
        "[core:error] [client 2001:db8::1:5123] AH00126: Invalid URI",
        # A line cut short, and sshd text written by another program.
        f"sshd[1]: Failed password for invalid user x from {FORGED}",
        f"Dec  2 10:00:00 web01 myapp[1]: Failed password for root from {FORGED} port 22 ssh2",
        f"myapp: login failed for user 'x from {FORGED} port 22'",
        # A syslog format without host name: "myapp:" is the program.
        f"Dec  2 10:00:00 myapp: sshd: Failed password for root from {FORGED} port 22 ssh2",
    ],
)
def test_ambiguous_or_unknown_lines_are_not_used(line: str) -> None:
    assert extract_source_ip(line) is None
    assert collect_suspicious_logs([line]) == {}


def test_a_successful_login_is_not_suspicious_because_of_its_user_name() -> None:
    line = f"sshd[1]: Accepted publickey for error-bot from {REAL} port 4000 ssh2: ED25519 SHA256:a"

    assert extract_source_ip(line) == REAL
    assert collect_suspicious_logs([line]) == {}


def test_unrecognized_suspicious_lines_with_an_ip_are_reported() -> None:
    unknown = f"myapp: login failed from {FORGED}."
    seen: list[str] = []

    collect_suspicious_logs(
        [*AUTH_LOG, "sshd[1]: error: kex_exchange_identification: read", unknown], seen.append
    )

    assert seen == [unknown]


def test_the_analysis_cycle_reports_unrecognized_lines() -> None:
    unknown = f"myapp: login failed from {FORGED}"
    selector = CandidateSelector(MagicMock(), threshold=1, cooldown_seconds=60)
    analyzer = MagicMock()
    seen: list[str] = []

    cli.run_analysis_cycle([unknown], selector, analyzer, None, seen.append)

    assert seen == [unknown]
    analyzer.process.assert_not_called()


def test_the_warning_about_unknown_formats_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    notice = UnknownFormatNotice()

    for _ in range(3):
        notice(f"myapp: login failed from {FORGED}")

    assert len(caplog.records) == 1
    assert FORGED not in caplog.text  # nothing from the line itself


def test_the_user_name_does_not_replace_the_ip_of_a_pam_line() -> None:
    line = (
        "sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
        f"ruser= rhost={REAL}  user=x tty=ssh ruser= rhost={FORGED}"
    )

    assert extract_source_ip(line) == REAL


@pytest.mark.parametrize(
    "line",
    [
        '2026/12/02 10:00:00 [error] 1#1: *1 open() "/usr/share/nginx/html/',
        "Invalid user x",
        "Failed password for invalid user x",
        "Connection closed by invalid user x",
        "Server listening on 0.0.0.0 port 22.",
        "Unable to negotiate with 203.0.113.66 port 4000: no matching cipher found.",
        "banner exchange: Connection from 203.0.113.66 port 4000: invalid format",
    ],
)
def test_logs_where_clients_can_write_whole_lines_are_refused(line: str) -> None:
    with pytest.raises(UnsafeLogError) as error:
        LogSafetyCheck()(line)

    assert line not in str(error.value)


@pytest.mark.parametrize(
    "first",
    [
        "sshd_hostkey_sign: some error",
        'kex_exchange_identification: client sent invalid protocol identifier "[02/Dec/2026:1',
        "error: some new message of sshd",
    ],
)
@pytest.mark.parametrize(
    "forged",
    [
        f"sshd: Failed password for root from {FORGED} port 1 ssh2",
        f"Dec  2 10:00:00 web01 sshd[1]: Invalid user x from {FORGED} port 1",
        f'{FORGED} - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1',
        f"[core:error] [client {FORGED}:1] 404 not found",
    ],
)
def test_a_log_that_mixes_formats_is_refused(first: str, forged: str) -> None:
    check = LogSafetyCheck()
    check(first)

    with pytest.raises(UnsafeLogError):
        check(forged)


def test_a_web_line_in_a_syslog_file_is_refused() -> None:
    check = LogSafetyCheck()
    check(AUTH_LOG[0])

    with pytest.raises(UnsafeLogError):
        check(APACHE_COMBINED[0])


def test_other_lines_do_not_stop_a_good_log() -> None:
    journal = LogSafetyCheck()
    for line in ["-- Boot 1234 --", "", "    second line of a message", *AUTH_LOG, "stray text"]:
        journal(line)
    journal(AUTH_LOG[1])
    web = LogSafetyCheck()
    for line in [
        "AH00558: httpd: Could not reliably determine the server's name",
        "[core:error] [client 203.0.113.12:51234] AH00126: Invalid URI",
        "sh: 1: convert: not found",
        *APACHE_COMBINED,
        'www.example.org - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
    ]:
        web(line)


@pytest.mark.parametrize("client", ["2001:db8:1:2:5:6::", "unix:", "localhost", "a:80 ::"])
def test_no_client_address_stops_a_good_access_log(client: str) -> None:
    odd = f'{client} - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 1 "-" "-"'

    for lines in ([APACHE_COMBINED[0], odd], [odd, APACHE_COMBINED[0]]):
        check = LogSafetyCheck()
        for line in lines:
            check(line)


def test_searching_for_an_ip_in_a_long_unknown_line_is_fast() -> None:
    lines = [f"[core:error] [client 2001:db8::1:5123] {char * 200_000}" for char in "1a:."]
    seen: list[str] = []

    start = time.perf_counter()
    collect_suspicious_logs(lines, seen.append)

    assert time.perf_counter() - start < 2  # it was quadratic: minutes
    assert seen == lines


@pytest.mark.parametrize("line", [*AUTH_LOG, *APACHE_COMBINED, "[core:error] [client x] y", ""])
def test_known_logs_are_not_refused(line: str) -> None:
    LogSafetyCheck()(line)
