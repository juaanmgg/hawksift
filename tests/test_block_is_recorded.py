"""Wherever HawkSift is cut, a firewall rule always has a row that will undo it."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.cli import GracefulShutdown
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.domain.ports import ThreatDetector
from hawksift.services.analyzer import UNCONFIRMED_HOURS, SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.rollback import RollbackWorker
from hawksift.services.sanitizer import LogSanitizer

IP = "203.0.113.5"
LOGS = {
    IP: [
        f"Dec  2 10:00:0{n} web01 sshd[{n}]: Failed password for root from {IP} port {n} ssh2"
        for n in range(1, 9)
    ]
}


class Firewall(FirewallAdapter):
    """Keeps the rules, and can be cut or fail before or after changing them."""

    def __init__(self) -> None:
        self.rules: set[str] = set()
        self.before: Callable[[], None] = lambda: None
        self.after: Callable[[], None] = lambda: None
        self.blocks = True
        self.unblocks = True

    def block_ip(self, ip: str) -> bool:
        self.before()
        self.rules.add(ip)
        works = self.blocks
        self.after()
        return works

    def unblock_ip(self, ip: str) -> bool:
        if self.unblocks:
            self.rules.discard(ip)
        return self.unblocks


class Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = datetime.now(timezone.utc)
        self.freeze(monkeypatch)

    def freeze(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(DatabaseManager, "_now_utc", staticmethod(lambda: self.now))

    def advance(self, **time: float) -> None:
        self.now += timedelta(**time)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


@pytest.fixture
def database(tmp_path: Path) -> DatabaseManager:
    return DatabaseManager(str(tmp_path / "threats.db"))


def analyze(
    database: DatabaseManager, firewall: Firewall, detector: ThreatDetector | None = None
) -> list[str]:
    analyzer = SOCAnalyzer(
        detector,
        HeuristicFallbackAnalyzer(),
        LogSanitizer(),
        database,
        firewall,
        None,
        [],
        24,
        auto_block=True,
    )
    return analyzer.process(LOGS)["actions"]


def undo_expired(database: DatabaseManager, firewall: Firewall) -> None:
    RollbackWorker(database, firewall)._process_expired()


def cut() -> None:
    raise GracefulShutdown


@pytest.mark.parametrize("moment", ["before", "after"])
def test_cut_while_blocking_leaves_nothing_behind(
    database: DatabaseManager, clock: Clock, moment: str
) -> None:
    firewall = Firewall()
    setattr(firewall, moment, cut)
    with pytest.raises(GracefulShutdown):
        analyze(database, firewall)

    clock.advance(minutes=3)
    assert not database.is_actively_blocked(IP)  # so an attack that goes on is seen again
    undo_expired(database, firewall)

    assert firewall.rules == set()
    assert database.get_expired_ips() == []


def test_cut_just_after_blocking_leaves_nothing_behind(
    database: DatabaseManager, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    firewall = Firewall()
    record = database.record_threat
    monkeypatch.setattr(
        database, "record_threat", lambda *row: cut() if firewall.rules else record(*row)
    )
    with pytest.raises(GracefulShutdown):
        analyze(database, firewall)
    monkeypatch.undo()
    clock.freeze(monkeypatch)
    assert firewall.rules == {IP}

    clock.advance(minutes=3)
    undo_expired(database, firewall)

    assert firewall.rules == set()


def test_nothing_is_blocked_if_it_cannot_be_recorded(
    database: DatabaseManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    firewall = Firewall()
    monkeypatch.setattr(database, "record_threat", lambda *_: cut())
    with pytest.raises(GracefulShutdown):
        analyze(database, firewall)

    assert firewall.rules == set()


def count_rows(database: DatabaseManager) -> int:
    with database._connection() as connection:
        return int(connection.execute("SELECT count(*) FROM threats").fetchone()[0])


def test_a_refused_block_leaves_neither_rule_nor_row(
    database: DatabaseManager, clock: Clock
) -> None:
    """ufw saves the rule before loading it, so it can fail and leave the rule there."""
    firewall = Firewall()
    firewall.blocks = False

    assert analyze(database, firewall) == [f"Firewall error: {IP}"]

    assert firewall.rules == set()
    assert count_rows(database) == 0


def test_if_the_refused_block_cannot_be_undone_either_it_is_tried_again(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    firewall.blocks = firewall.unblocks = False

    analyze(database, firewall)
    undo_expired(database, firewall)
    assert firewall.rules == {IP}
    assert not database.is_actively_blocked(IP)

    firewall.unblocks = True
    undo_expired(database, firewall)

    assert firewall.rules == set()
    assert database.get_expired_ips() == []


def test_the_rule_of_an_earlier_block_is_not_forgotten_if_the_new_one_is_refused(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)
    firewall.blocks = firewall.unblocks = False
    analyze(database, firewall)
    assert firewall.rules == {IP}

    firewall.unblocks = True
    undo_expired(database, firewall)

    assert firewall.rules == set()


@pytest.mark.parametrize("moment", ["before", "after"])
def test_a_block_that_takes_longer_than_its_row_is_recorded_anyway(
    database: DatabaseManager, clock: Clock, moment: str
) -> None:
    """A computer that was suspended, for example: the clock jumps in the middle."""
    firewall = Firewall()

    def late() -> None:
        firewall.before = firewall.after = lambda: None
        clock.advance(minutes=5)
        undo_expired(database, firewall)

    setattr(firewall, moment, late)
    analyze(database, firewall)

    assert firewall.rules == {IP}
    assert database.is_actively_blocked(IP)


def test_the_same_ip_twice_in_a_report_is_blocked_once(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    threat = ThreatItem(ip=IP, type="Scanner", severity=SeverityEnum.HIGH)
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(threats=[threat, threat])
    firewall.after = lambda: setattr(firewall, "blocks", False)  # the second one would fail

    assert analyze(database, firewall, detector)[1:] == [f"Already blocked: {IP}"]


def test_a_finished_block_lasts_the_whole_ban(database: DatabaseManager, clock: Clock) -> None:
    firewall = Firewall()
    analyze(database, firewall)

    clock.advance(hours=23, minutes=59)
    undo_expired(database, firewall)
    assert firewall.rules == {IP}
    clock.advance(minutes=2)
    undo_expired(database, firewall)
    assert firewall.rules == set()


class BlockedMeanwhile(DatabaseManager):
    """Another thread acts just after the list of expired IPs is read."""

    def __init__(self, database: DatabaseManager, action: Callable[[], object]) -> None:
        super().__init__(database.db_path)
        self.action = action

    def get_expired_ips(self) -> list[str]:
        expired = super().get_expired_ips()
        self.action()
        return expired


def test_an_ip_blocked_again_while_it_is_being_undone_stays_blocked(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)

    undo_expired(BlockedMeanwhile(database, lambda: analyze(database, firewall)), firewall)

    assert database.is_actively_blocked(IP)
    assert firewall.rules == {IP}


def test_an_ip_that_cannot_be_blocked_again_is_not_taken_as_blocked(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)

    def block_and_break() -> None:
        analyze(database, firewall)
        firewall.blocks = False

    undo_expired(BlockedMeanwhile(database, block_and_break), firewall)

    assert not database.is_actively_blocked(IP)


def test_two_processes_with_one_database_undo_a_block_once(
    database: DatabaseManager, clock: Clock
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)

    undo_expired(BlockedMeanwhile(database, lambda: undo_expired(database, firewall)), firewall)

    assert firewall.rules == set()


def test_a_failed_undo_that_removes_the_rule_of_a_renewed_block_restores_it(
    database: DatabaseManager, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)

    def fails_after_removing(ip: str) -> bool:
        firewall.rules.discard(ip)
        return False

    monkeypatch.setattr(firewall, "unblock_ip", fails_after_removing)
    undo_expired(BlockedMeanwhile(database, lambda: analyze(database, firewall)), firewall)

    assert database.is_actively_blocked(IP)
    assert firewall.rules == {IP}


def test_a_rule_restored_for_a_block_that_was_refused_meanwhile_is_removed(
    database: DatabaseManager, clock: Clock
) -> None:
    """Two processes: one restores the rule of a row that the other is about to delete."""
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)

    def being_blocked() -> None:
        database.record_threat(IP, "Unknown", "Scanner", "High", UNCONFIRMED_HOURS)
        firewall.before = lambda: database.forget_block(IP)

    undo_expired(BlockedMeanwhile(database, being_blocked), firewall)

    assert count_rows(database) == 0
    assert firewall.rules == set()


def test_a_block_confirmed_while_a_restored_rule_is_removed_keeps_its_rule(
    database: DatabaseManager, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    firewall = Firewall()
    analyze(database, firewall)
    clock.advance(hours=25)
    remove = firewall.unblock_ip
    removals: list[str] = []

    def block_again_before_the_second(ip: str) -> bool:
        removals.append(ip)
        if len(removals) == 2:
            firewall.before = lambda: None
            analyze(database, firewall)
        return remove(ip)

    def being_blocked() -> None:
        database.record_threat(IP, "Unknown", "Scanner", "High", UNCONFIRMED_HOURS)
        firewall.before = lambda: database.forget_block(IP)

    monkeypatch.setattr(firewall, "unblock_ip", block_again_before_the_second)
    undo_expired(BlockedMeanwhile(database, being_blocked), firewall)

    assert len(removals) == 2
    assert database.is_actively_blocked(IP)
    assert firewall.rules == {IP}
