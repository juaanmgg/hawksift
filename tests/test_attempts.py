"""Counting login attempts, not lines: who gets blocked and who does not."""

from datetime import datetime, timedelta

import pytest

from hawksift.bench.evaluation import ReplaySettings, replay
from hawksift.bench.generator import LogEvent
from hawksift.domain.models import SeverityEnum
from hawksift.services.attempts import AttemptCounter, count_attempts
from hawksift.services.candidates import login_grace
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.log_lines import parse_line

IP = "203.0.113.9"
START = datetime(2026, 12, 25, 10)
Step = tuple[float, str]


def typo(second: float, port: int, user: str = "jaun") -> list[Step]:
    """What sshd writes when somebody types a user that does not exist and gives up."""
    return [
        (second, f"Invalid user {user} from {IP} port {port}"),
        (second + 2, f"Failed password for invalid user {user} from {IP} port {port} ssh2"),
        (second + 3, f"Connection closed by invalid user {user} {IP} port {port} [preauth]"),
    ]


def wrong(second: float, port: int, user: str = "juan") -> Step:
    return (second, f"Failed password for {user} from {IP} port {port} ssh2")


def login(second: float, port: int, user: str = "juan") -> Step:
    return (second, f"Accepted password for {user} from {IP} port {port} ssh2")


def agent(second: float, port: int, keys: int) -> list[Step]:
    start = f"Failed publickey for invalid user jaun from {IP} port {port} ssh2: RSA SHA256:"
    return [
        (second, f"Invalid user jaun from {IP} port {port}"),
        *((second + 1, f"{start}{key}") for key in range(keys)),
    ]


def syslog(second: float, message: str) -> str:
    when = START + timedelta(seconds=second)
    return f"{when:%b %d %H:%M:%S} web01 sshd[1]: {message}"


def is_blocked(steps: list[Step], settings: ReplaySettings | None = None) -> bool:
    """Replays the lines through the real pipeline with a simulated --auto-block."""
    events = [
        LogEvent(START + timedelta(seconds=second), "auth", syslog(second, message))
        for second, message in sorted(steps, key=lambda step: step[0])
    ]
    return IP in replay(events, None, settings).blocked


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param(typo(0, 1), id="mistyped user, once"),
        pytest.param([*typo(0, 1), login(12, 2)], id="mistyped user, then in"),
        pytest.param([*typo(0, 1), *typo(8, 2)], id="mistyped user, twice"),
        pytest.param([wrong(0, 1), wrong(4, 1), wrong(8, 1), login(25, 2)], id="3 wrong, then in"),
        pytest.param([*[wrong(4 * n, 1) for n in range(5)], login(35, 2)], id="5 wrong, then in"),
        pytest.param(
            [*[wrong(4 * n, 1) for n in range(3)], login(15, 1), wrong(18, 2)], id="again"
        ),
        pytest.param(agent(0, 1, keys=5), id="an agent with 5 keys"),
    ],
)
def test_a_person_who_gets_it_wrong_is_not_blocked(steps: list[Step]) -> None:
    assert not is_blocked(steps)


ROOT_GUESSES = [wrong(second, second + 1, "root") for second in range(20)]


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([wrong(3 * n, 1, "root") for n in range(3)], id="3 passwords and gone"),
        pytest.param([wrong(20 * n, n + 1, "root") for n in range(3)], id="spread over the window"),
        pytest.param([wrong(20 * n, n + 1, "root") for n in range(9)], id="never stops for 30 s"),
        pytest.param([step for n in range(3) for step in typo(2 * n, n, f"u{n}")], id="3 users"),
        pytest.param([*ROOT_GUESSES, login(21, 99, "root")], id="many, and guessed it"),
        pytest.param(
            [*[wrong(2 * n, 1, "root") for n in range(4)], login(9, 2, "bob")],
            id="logs in as somebody else",
        ),
        pytest.param([login(0, 1), *[wrong(5 + n, 2) for n in range(3)]], id="fails after login"),
        pytest.param(
            [
                (second, f"Failed publickey for root from {IP} port {second} ssh2: RSA SHA256:a")
                for second in range(1, 9)
            ],
            id="one key per connection",
        ),
        pytest.param(
            [
                (0, f"message repeated 5 times: [ Failed password for root from {IP} port 1 ssh2]"),
                wrong(1, 1, "root"),
            ],
            id="repeated messages",
        ),
    ],
)
def test_an_attack_is_still_blocked(steps: list[Step]) -> None:
    assert is_blocked(steps)


@pytest.mark.parametrize("window", [5, 10, 20, 30, 31, 45, 60, 120])
@pytest.mark.parametrize("delay", [0.0, 0.1, 3.3, 7.7, 9.9])
def test_the_wait_never_loses_an_attack(window: int, delay: float) -> None:
    steps = [(0.0, "Server listening on 0.0.0.0 port 22.")]
    steps += [wrong(delay + n, 1, "root") for n in range(3)]

    assert is_blocked(steps, ReplaySettings(window_seconds=window))


def test_the_wait_depends_on_the_window() -> None:
    assert [login_grace(seconds) for seconds in (5, 30, 40, 60, 600)] == [0, 0, 10, 30, 30]


@pytest.mark.parametrize(
    ("steps", "expected"),
    [
        (typo(0, 1), 1),
        (agent(0, 1, keys=5), 1),
        ([*agent(0, 1, keys=3), wrong(2, 1, "jaun")], 1),
        ([wrong(0, 1), wrong(1, 1), wrong(2, 2)], 3),
        ([(0, f"banner exchange: Connection from {IP} port 1: invalid format")], 1),
        (
            [(0, f"message repeated 4 times: [ Failed password for root from {IP} port 1 ssh2]")],
            4,
        ),
        (
            [
                (
                    0,
                    "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                    f"ruser= rhost={IP}  user=root",
                )
            ],
            0,
        ),
    ],
)
def test_count_attempts(steps: list[Step], expected: int) -> None:
    parsed = [parse_line(syslog(second, message)) for second, message in steps]

    assert count_attempts(line for line in parsed if line is not None) == expected


def test_the_counter_remembers_a_bounded_number_of_connections() -> None:
    counter = AttemptCounter()
    for port in range(1, 2000):
        line = parse_line(syslog(0, f"Invalid user x from {IP} port {port}"))
        assert line is not None
        assert counter.add(line) == 1

    assert len(counter._connections) <= 256


def test_the_severity_depends_on_attempts_and_not_on_lines() -> None:
    lines = [syslog(second, message) for second, message in typo(0, 1)]

    (threat,) = HeuristicFallbackAnalyzer(ssh_threshold=3).analyze({IP: lines}).threats

    assert threat.severity is SeverityEnum.MEDIUM
