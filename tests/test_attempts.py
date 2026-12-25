"""Counting login attempts, not lines: who gets blocked and who does not."""

import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hawksift.adapters.database import DatabaseManager
from hawksift.bench.evaluation import ReplaySettings, replay
from hawksift.bench.generator import LogEvent
from hawksift.domain.models import SeverityEnum
from hawksift.services.attempts import AttemptCounter, count_attempts
from hawksift.services.candidates import LOGIN_GRACE, CandidateSelector
from hawksift.services.collector import collect_suspicious_logs
from hawksift.services.cycle import run_analysis_cycle
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.log_lines import parse_line
from hawksift.services.monitor import WindowMonitor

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


def key_login(second: float, port: int, wrong_keys: int = 3) -> list[Step]:
    """An agent whose right key is not the first one: sshd logs the third failure and on."""
    end = f"juan from {IP} port {port} ssh2: RSA SHA256:"
    return [
        *((second, f"Failed publickey for {end}{key}") for key in range(wrong_keys)),
        (second + 1, f"Accepted publickey for {end}right"),
    ]


@pytest.mark.parametrize("connections", [5, 6, 8, 20])
@pytest.mark.parametrize("start", [0, 9.5, 12])
def test_parallel_connections_with_several_keys_are_not_blocked(
    connections: int, start: float
) -> None:
    steps = [step for port in range(connections) for step in key_login(start, port)]
    later = [step for port in range(connections) for step in key_login(start + 1200, port)]

    assert not is_blocked([(0, "Server listening on 0.0.0.0 port 22."), *steps])
    assert not is_blocked([*steps, *later], ReplaySettings(threshold=100))


def test_a_wrong_key_is_not_a_guess() -> None:
    """A job with the wrong key: nobody can guess a key, and before it was not blocked."""
    steps = [
        (second, f"Failed publickey for backup from {IP} port {second} ssh2: RSA SHA256:a")
        for second in range(1, 9)
    ]

    assert not is_blocked(steps)


def test_a_key_before_each_password_does_not_hide_the_passwords() -> None:
    key = f"Failed publickey for root from {IP} port"
    steps = [(second, f"{key} {second} ssh2: RSA SHA256:a") for second in range(1, 9)]
    steps += [wrong(second + 0.5, second, "root") for second in range(1, 9)]

    assert is_blocked([*steps, login(20, 99, "root")])


@pytest.mark.parametrize("offset", [3.0, 5.5, 8.0])
@pytest.mark.parametrize("line", ["password", "invalid"])
def test_keys_do_not_hide_slow_guesses(offset: float, line: str) -> None:
    steps: list[Step] = [(0, "Server listening on 0.0.0.0 port 22.")]
    for n in range(60):
        second = offset + 70 * n
        guess = (second, f"Invalid user u{n} from {IP} port {n + 100}")
        steps.append(wrong(second, n + 100, "root") if line == "password" else guess)
        key = f"Failed publickey for root from {IP} port 7 ssh2: RSA SHA256:"
        steps += [(second + 1, f"{key}{index}") for index in range(24)]

    assert is_blocked(steps)


def test_one_wrong_password_next_to_a_job_with_a_wrong_key_is_not_blocked() -> None:
    steps: list[Step] = [(0, "Server listening on 0.0.0.0 port 22.")]
    for n in range(12):
        key = f"Failed publickey for backup from {IP} port {n + 100} ssh2: RSA SHA256:"
        steps += [(300 * n + 5, f"{key}{index}") for index in range(3)]
    steps.append(wrong(1000, 99, "juan"))

    assert not is_blocked(sorted(steps, key=lambda step: step[0]))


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


def guesses(port: int, users: list[str]) -> list[Step]:
    return [wrong(index / 10, port, user) for index, user in enumerate(users)]


@pytest.mark.parametrize("users", [["root"] * 8, [f"u{n}" for n in range(9)]])
def test_an_own_account_on_the_same_port_does_not_forgive_other_users(users: list[str]) -> None:
    steps = [*guesses(7, users), wrong(2, 7, "bob"), login(3, 8, "bob")]

    assert is_blocked(steps, ReplaySettings(slow_threshold=1000))


def test_many_users_from_the_same_port_are_many_attempts() -> None:
    steps = [(float(n), f"Invalid user u{n} from {IP} port 7") for n in range(50)]

    assert is_blocked(steps, ReplaySettings(slow_threshold=1000))


def test_one_failure_of_another_user_does_not_reduce_the_evidence() -> None:
    steps = [wrong(0, 1, "root"), wrong(5, 1, "root"), wrong(39, 2, "root"), wrong(65, 3, "admin")]

    assert is_blocked(steps, ReplaySettings(min_severity=SeverityEnum.HIGH))


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class Watch:
    """The monitoring loop with a simulated clock and an analyzer that can be slow or fail."""

    def __init__(self, tmp_path: Path) -> None:
        self.clock = Clock()
        self.analyzer = MagicMock()
        self.selector = CandidateSelector(
            DatabaseManager(str(tmp_path / "threats.db")),
            threshold=3,
            cooldown_seconds=60,
            clock=self.clock,
            login_grace_seconds=LOGIN_GRACE,
        )
        self.monitor = WindowMonitor(
            lambda lines: run_analysis_cycle(lines, self.selector, self.analyzer),
            window_seconds=60,
            clock=self.clock,
            pending=self.selector.has_waiting,
        )

    def add(self, steps: list[Step]) -> None:
        for second, message in steps:
            self.clock.now = max(self.clock.now, second)
            line = syslog(second, message)
            self.selector.observe(line)
            self.monitor.add_line(line)

    def idle_until(self, second: float) -> None:
        while self.clock.now < second:
            self.clock.now += 1
            self.monitor.tick()

    def analyzed(self) -> list[str]:
        return [ip for call in self.analyzer.process.call_args_list for ip in call.args[0]]


SHORT_ATTACK = [wrong(5, 1, "root"), wrong(6, 1, "root"), wrong(7, 1, "root")]


def test_a_slow_analysis_of_another_ip_does_not_lose_the_waiting_one(tmp_path: Path) -> None:
    watch = Watch(tmp_path)
    other = "198.51.100.20"

    def slow(_logs: object) -> dict[str, list[str]]:
        watch.clock.now += 75  # longer than the window
        return {"actions": []}

    watch.analyzer.process.side_effect = slow
    watch.add(SHORT_ATTACK)
    watch.add([(8, f"Failed password for u{n} from {other} port {n} ssh2") for n in range(9)])
    watch.idle_until(300)

    assert watch.analyzed() == [other, IP]


def test_a_failed_analysis_is_retried_after_the_wait(tmp_path: Path) -> None:
    watch = Watch(tmp_path)
    watch.analyzer.process.side_effect = [RuntimeError("database is locked"), {"actions": []}]
    watch.add(SHORT_ATTACK)
    watch.idle_until(300)

    assert watch.analyzed() == [IP, IP]
    assert not watch.selector.has_waiting()


def test_an_analysis_that_always_fails_does_not_accumulate_work(tmp_path: Path) -> None:
    watch = Watch(tmp_path)
    watch.analyzer.process.side_effect = RuntimeError("disk full")
    watch.add(SHORT_ATTACK)
    watch.idle_until(30)
    watch.add([wrong(30 + second / 2, second, "root") for second in range(1, 1200)])
    sent = [len(call.args[0][IP]) for call in watch.analyzer.process.call_args_list]
    assert max(sent) <= 2 * 60 + 2  # what fits in the window

    watch.add([wrong(700, 1, "root"), wrong(701, 1, "root"), wrong(702, 1, "root")])
    watch.idle_until(730)
    assert watch.selector.has_waiting()
    watch.idle_until(1000)
    assert not watch.selector.has_waiting()
    calls = watch.analyzer.process.call_count
    watch.idle_until(2000)
    assert watch.analyzer.process.call_count == calls


def test_failures_that_left_the_window_count_when_forgiving() -> None:
    seconds = (1, 2, 3, 35, 64, 65, 66)
    steps = [wrong(second, second, "root") for second in seconds]

    assert is_blocked([*steps, login(67, 99, "root")])


def test_a_login_during_the_wait_ends_it(tmp_path: Path) -> None:
    watch = Watch(tmp_path)
    watch.add([wrong(5, 1), wrong(6, 1), wrong(7, 1)])
    watch.idle_until(20)
    assert watch.selector.has_waiting()

    watch.add([login(21, 2)])
    assert not watch.selector.has_waiting()
    watch.idle_until(300)
    assert watch.analyzed() == []


def test_a_login_of_another_user_does_not_end_the_wait(tmp_path: Path) -> None:
    watch = Watch(tmp_path)
    watch.add(SHORT_ATTACK)
    watch.idle_until(20)
    watch.add([login(21, 2, "bob")])
    watch.idle_until(300)

    assert watch.analyzed() == [IP]


def test_many_logins_do_not_make_the_collection_slow() -> None:
    lines = []
    for port in range(1, 8000):
        lines.append(syslog(0, wrong(0, port, "root")[1]))
        lines.append(syslog(0, login(0, port, "bob")[1]))

    start = time.perf_counter()
    grouped = collect_suspicious_logs(lines)

    assert time.perf_counter() - start < 3  # it was quadratic
    assert len(grouped[IP]) == 7999


@pytest.mark.parametrize(
    ("steps", "expected"),
    [
        (typo(0, 1), 1),
        (agent(0, 1, keys=5), 1),
        ([*agent(0, 1, keys=3), wrong(2, 1, "jaun")], 1),
        ([wrong(0, 1), wrong(1, 1), wrong(2, 2)], 3),
        ([*typo(0, 1, "a"), *typo(4, 1, "b")], 2),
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
