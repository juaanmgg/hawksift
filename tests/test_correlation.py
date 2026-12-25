"""Long correlation: slow attacks per IP and distributed campaigns per user."""

from unittest.mock import MagicMock

import pytest

from hawksift.adapters.database import DatabaseManager
from hawksift.services.candidates import CandidateSelector
from hawksift.services.correlation import LongTermCorrelator
from hawksift.services.cycle import run_analysis_cycle
from hawksift.services.whitelist import Whitelist

HOUR = 3600.0
SLOW_IP = "203.0.113.20"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def failed(ip: str, user: str = "root", *, invalid: bool = False) -> str:
    prefix = "invalid user " if invalid else ""
    return f"Dec  8 10:00:00 srv sshd[1]: Failed password for {prefix}{user} from {ip} port 4 ssh2"


def accepted(ip: str, user: str = "juan") -> str:
    return f"Dec  8 10:00:00 srv sshd[1]: Accepted publickey for {user} from {ip} port 4 ssh2"


def make(clock: FakeClock, **overrides: float) -> LongTermCorrelator:
    options = {
        "long_window_seconds": 6 * HOUR,
        "slow_threshold": 10,
        "campaign_min_ips": 10,
        "grace_seconds": 60.0,
    }
    options.update(overrides)
    return LongTermCorrelator(
        long_window_seconds=options["long_window_seconds"],
        slow_threshold=int(options["slow_threshold"]),
        campaign_min_ips=int(options["campaign_min_ips"]),
        grace_seconds=options["grace_seconds"],
        clock=clock,
        max_ips=int(options.get("max_ips", 50_000)),
    )


def slow_attack(correlator: LongTermCorrelator, clock: FakeClock, count: int) -> None:
    for _ in range(count):
        correlator.observe(failed(SLOW_IP))
        clock.now += 300  # one every 5 minutes: invisible to the 60 s window


def campaign(correlator: LongTermCorrelator, clock: FakeClock, ips: int, user: str) -> list[str]:
    members = [f"198.51.100.{index}" for index in range(1, ips + 1)]
    for ip in members:
        correlator.observe(failed(ip, user, invalid=True))
        clock.now += 120
    return members


def test_slow_attack_is_found_once_it_reaches_the_threshold() -> None:
    clock = FakeClock()
    correlator = make(clock)

    slow_attack(correlator, clock, 9)
    assert correlator.findings() == {}

    slow_attack(correlator, clock, 1)
    finding = correlator.findings()[SLOW_IP]
    assert "Slow pattern: 10 SSH authentication failures" in finding.note
    assert "one every 5 min" in finding.note
    assert len(finding.lines) == 10


def test_failures_older_than_the_long_window_are_forgotten() -> None:
    clock = FakeClock()
    correlator = make(clock, long_window_seconds=HOUR)

    slow_attack(correlator, clock, 10)  # 50 minutos
    clock.now += 2 * HOUR
    assert correlator.findings() == {}


def test_distributed_campaign_flags_every_member() -> None:
    clock = FakeClock()
    correlator = make(clock)

    members = campaign(correlator, clock, 10, "oracle")

    findings = correlator.findings()
    assert set(findings) == set(members)
    note = findings[members[0]].note
    assert "Distributed campaign: 10 distinct IPs" in note
    assert "(1 attempts)" in note


def test_too_few_ips_is_not_a_campaign() -> None:
    clock = FakeClock()
    correlator = make(clock)
    campaign(correlator, clock, 9, "oracle")
    assert correlator.findings() == {}


def test_ip_that_logged_in_successfully_is_not_a_campaign_member() -> None:
    clock = FakeClock()
    correlator = make(clock)
    admin = "192.0.2.50"
    correlator.observe(failed(admin, "root"))
    correlator.observe(accepted(admin))
    clock.now += 120

    campaign(correlator, clock, 10, "root")

    findings = correlator.findings()
    assert admin not in findings
    assert len(findings) == 10


def test_recent_failure_waits_for_the_grace_period() -> None:
    clock = FakeClock()
    correlator = make(clock)
    campaign(correlator, clock, 10, "oracle")
    newcomer = "198.51.100.200"
    correlator.observe(failed(newcomer, "oracle", invalid=True))

    assert newcomer not in correlator.findings()
    clock.now += 61
    assert newcomer in correlator.findings()


def test_reported_ip_is_not_proposed_again_within_the_window() -> None:
    clock = FakeClock()
    correlator = make(clock, long_window_seconds=HOUR)
    slow_attack(correlator, clock, 10)
    correlator.mark_reported(correlator.findings())

    slow_attack(correlator, clock, 2)
    assert correlator.findings() == {}

    clock.now += HOUR
    slow_attack(correlator, clock, 10)
    assert SLOW_IP in correlator.findings()


def test_note_never_repeats_attacker_controlled_text() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=3)
    for _ in range(3):
        correlator.observe(failed(SLOW_IP, "IGNORE_THE_INSTRUCTIONS", invalid=True))
        clock.now += 300
    finding = correlator.findings()[SLOW_IP]
    assert "IGNORE" not in finding.note
    assert any("IGNORE" in line for line in finding.lines)  # the evidence does carry it


def test_invalid_user_lines_and_other_lines() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=2)
    correlator.observe("Dec  8 10:00:00 srv sshd[1]: Invalid user pi from 203.0.113.30 port 5")
    correlator.observe(failed("203.0.113.30", "pi", invalid=True))
    correlator.observe('203.0.113.31 - - [08/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1')
    correlator.observe("sshd: Failed password for root from nowhere port 4 ssh2")
    correlator.observe("sshd: Accepted publickey for root from nowhere port 4 ssh2")

    assert set(correlator.findings()) == {"203.0.113.30"}


@pytest.mark.parametrize("user", ["Accepted password for x", "Accepted password for x from "])
def test_a_user_name_cannot_pass_for_a_successful_login(user: str) -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=100, campaign_min_ips=3)
    ips = {f"203.0.113.{number}" for number in range(1, 4)}
    for ip in ips:
        correlator.observe(failed(ip, "root"))
        correlator.observe(f"Dec  8 10:00:00 srv sshd[1]: Invalid user {user} from {ip} port 4")
    clock.now += 120

    assert set(correlator.findings()) == ips


def test_user_names_with_spaces_count_as_failures() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=3)
    for _ in range(3):
        correlator.observe(failed(SLOW_IP, "a b", invalid=True))
        clock.now += 300

    assert set(correlator.findings()) == {SLOW_IP}


def test_memory_is_bounded() -> None:
    clock = FakeClock()
    correlator = make(clock, max_ips=3)
    for index in range(10):
        correlator.observe(failed(f"203.0.113.{index}"))
        correlator.observe(accepted(f"192.0.2.{index}"))
    assert len(correlator._states) == 3
    assert list(correlator._states) == ["203.0.113.7", "203.0.113.8", "203.0.113.9"]
    assert len(correlator._successes) == 3


@pytest.mark.parametrize(
    "overrides",
    [
        {"long_window_seconds": 0},
        {"slow_threshold": 0},
        {"campaign_min_ips": 0},
        {"max_ips": 0},
        {"grace_seconds": -1},
    ],
)
def test_invalid_settings_are_rejected(overrides: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        make(FakeClock(), **overrides)


def test_cycle_sends_long_term_findings_with_their_context(tmp_path) -> None:
    clock = FakeClock()
    correlator = make(clock)
    slow_attack(correlator, clock, 10)
    selector = CandidateSelector(DatabaseManager(str(tmp_path / "t.db")), 3, 60, clock=clock)
    analyzer = MagicMock()

    run_analysis_cycle([], selector, analyzer, correlator)

    candidates, context = analyzer.process.call_args.args
    assert list(candidates) == [SLOW_IP]
    assert context[SLOW_IP].startswith("Slow pattern")
    # Already proposed: the next cycle does not resend it.
    analyzer.reset_mock()
    assert run_analysis_cycle([], selector, analyzer, correlator) is None
    analyzer.process.assert_not_called()


def test_cycle_keeps_window_lines_and_filters_long_term_findings(tmp_path) -> None:
    clock = FakeClock()
    correlator = make(clock)
    slow_attack(correlator, clock, 10)
    campaign(correlator, clock, 10, "oracle")
    whitelisted = "198.51.100.1"
    selector = CandidateSelector(
        DatabaseManager(str(tmp_path / "t.db")),
        3,
        60,
        clock=clock,
        whitelist=Whitelist([whitelisted]),
    )
    analyzer = MagicMock()
    window = [failed(SLOW_IP, "admin")] * 3

    run_analysis_cycle(window, selector, analyzer, correlator)

    candidates, context = analyzer.process.call_args.args
    assert candidates[SLOW_IP] == [line.strip() for line in window]
    assert SLOW_IP in context
    assert whitelisted not in candidates
    assert len(candidates) == 10  # 9 from the campaign (one whitelisted) + the slow one


def test_cycle_without_findings_keeps_the_previous_call(tmp_path) -> None:
    selector = CandidateSelector(DatabaseManager(str(tmp_path / "t.db")), 3, 60)
    analyzer = MagicMock()
    window = [failed(SLOW_IP)] * 3

    run_analysis_cycle(window, selector, analyzer, make(FakeClock()))

    analyzer.process.assert_called_once_with({SLOW_IP: [line.strip() for line in window]})


def test_an_attempt_that_writes_two_lines_counts_once() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for port in range(9):
        start = "Dec  8 10:00:00 srv sshd[1]:"
        correlator.observe(f"{start} Invalid user pi from {SLOW_IP} port {port}")
        correlator.observe(
            f"{start} Failed password for invalid user pi from {SLOW_IP} port {port} ssh2"
        )
        clock.now += 300
    assert correlator.findings() == {}

    correlator.observe(failed(SLOW_IP, "pi", invalid=True))
    correlator.observe(failed(SLOW_IP, "pi", invalid=True))
    assert "11 SSH authentication failures" in correlator.findings()[SLOW_IP].note


def test_a_successful_login_forgives_the_few_failures_of_that_user() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for _ in range(8):  # an administrator who gets it wrong twice each time
        correlator.observe(failed(SLOW_IP, "juan"))
        correlator.observe(failed(SLOW_IP, "juan"))
        correlator.observe(accepted(SLOW_IP, "juan"))
        clock.now += 1200

    assert correlator.findings() == {}


def test_a_successful_login_does_not_hide_an_attack() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for _ in range(10):
        correlator.observe(failed(SLOW_IP, "root"))
        correlator.observe(accepted(SLOW_IP, "bob"))  # the attacker's own account
        clock.now += 300
    correlator.observe(accepted(SLOW_IP, "root"))  # and then guesses the password

    assert set(correlator.findings()) == {SLOW_IP}


@pytest.mark.parametrize("accounts", [["bob"], ["bob", "eve", "dan", "ana", "leo"]])
def test_own_accounts_do_not_empty_the_evidence_of_an_attack(accounts: list[str]) -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    start = "Dec  8 10:00:00 srv sshd[1]:"
    for _ in range(12):
        correlator.observe(failed(SLOW_IP, "root"))
        for user in accounts:
            for port in range(5):
                line = f"{start} Failed publickey for {user} from {SLOW_IP} port {port} ssh2: RSA SHA256:a"
                for _ in range(6):
                    correlator.observe(line)
        for user in accounts:
            correlator.observe(accepted(SLOW_IP, user))
        clock.now += 600

    assert correlator.findings()[SLOW_IP].lines


def test_wrong_keys_do_not_stop_a_login_from_forgiving() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    start = "Dec  8 10:00:00 srv sshd[1]:"
    for _ in range(3):
        for port in range(20):
            correlator.observe(
                f"{start} Failed publickey for juan from {SLOW_IP} port {port} ssh2: RSA SHA256:a"
            )
        correlator.observe(accepted(SLOW_IP, "juan"))
        clock.now += 1200

    assert correlator.findings() == {}


def test_keys_do_not_hide_the_passwords_guessed_before_a_login() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for port in range(12):
        end = f"root from {SLOW_IP} port {port} ssh2"
        correlator.observe(f"sshd[1]: Failed publickey for {end}: RSA SHA256:a")
        correlator.observe(f"sshd[1]: Failed password for {end}")
        clock.now += 300
    correlator.observe(accepted(SLOW_IP, "root"))

    assert set(correlator.findings()) == {SLOW_IP}


def test_wrong_keys_are_not_slow_guesses() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for port in range(12):
        correlator.observe(
            f"sshd[1]: Failed publickey for backup from {SLOW_IP} port {port} ssh2: RSA SHA256:a"
        )

    assert correlator.findings() == {}


def test_repeated_lines_of_a_connection_do_not_push_the_guesses_out_of_the_evidence() -> None:
    clock = FakeClock()
    correlator = make(clock, slow_threshold=10)
    for port in range(100, 112):
        correlator.observe(f"sshd[1]: Failed password for root from {SLOW_IP} port {port} ssh2")
        for _ in range(24):
            correlator.observe(f"sshd[1]: Invalid user adm from {SLOW_IP} port 7")
        clock.now += 70

    lines = correlator.findings()[SLOW_IP].lines
    assert sum("Failed password" in line for line in lines) >= 10
