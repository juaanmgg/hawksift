import sqlite3
from unittest.mock import MagicMock

import pytest

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.rollback import RollbackWorker
from hawksift.services.sanitizer import LogSanitizer


def test_end_to_end_detection_persistence_and_rollback(tmp_path) -> None:
    log_path = tmp_path / "auth.log"
    events = [
        "Failed password for root from 203.0.113.50\n",
        "Failed password for admin from 203.0.113.50\n",
        "Invalid user guest from 203.0.113.50\n",
    ]
    log_path.write_text("".join(events), encoding="utf-8")

    database = DatabaseManager(str(tmp_path / "threats.db"))
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.return_value = True
    firewall.unblock_ip.return_value = True
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.return_value = "ES"
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(
        threats=[
            ThreatItem(
                ip="203.0.113.50",
                type="SSH Brute Force",
                severity=SeverityEnum.HIGH,
            )
        ]
    )
    analyzer = SOCAnalyzer(
        detector=detector,
        fallback=HeuristicFallbackAnalyzer(),
        sanitizer=LogSanitizer(),
        database=database,
        firewall=firewall,
        geoip=geoip,
        whitelist=set(),
        ban_time_hours=1,
        auto_block=True,
    )

    result = analyzer.process({"203.0.113.50": log_path.read_text(encoding="utf-8").splitlines()})

    assert result["actions"] == ["Blocked: 203.0.113.50 - SSH Brute Force"]
    with database._connection() as connection:
        active = connection.execute(
            "SELECT active FROM threats WHERE ip = ?", ("203.0.113.50",)
        ).fetchone()[0]
        connection.execute(
            "UPDATE threats SET expires_at = ? WHERE ip = ?",
            ("2000-01-01T00:00:00+00:00", "203.0.113.50"),
        )
    assert active == 1

    worker = RollbackWorker(database, firewall, interval=0.01)
    worker._process_expired()

    firewall.unblock_ip.assert_called_once_with("203.0.113.50")
    with sqlite3.connect(tmp_path / "threats.db") as connection:
        inactive = connection.execute(
            "SELECT active FROM threats WHERE ip = ?", ("203.0.113.50",)
        ).fetchone()[0]
    assert inactive == 0


def test_a_firewall_failure_leaves_no_row() -> None:
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(
        threats=[ThreatItem(ip="198.51.100.8", type="Scanner", severity=SeverityEnum.MEDIUM)]
    )
    database = MagicMock()
    database.is_actively_blocked.return_value = False
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.return_value = False
    analyzer = SOCAnalyzer(
        detector=detector,
        fallback=HeuristicFallbackAnalyzer(),
        sanitizer=LogSanitizer(),
        database=database,
        firewall=firewall,
        geoip=MagicMock(spec=GeoIPProvider),
        whitelist=set(),
        ban_time_hours=1,
        auto_block=True,
    )

    result = analyzer.process({"198.51.100.8": ["error"]})

    assert result["actions"] == ["Firewall error: 198.51.100.8"]
    firewall.undo_refused_block.assert_called_once_with("198.51.100.8")
    database.forget_block.assert_called_once_with("198.51.100.8")


@pytest.mark.parametrize("mode", [{}, {"auto_block": True, "dry_run": True}])
def test_without_opting_in_nothing_touches_firewall_database_or_geoip(
    mode: dict[str, bool],
) -> None:
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(
        threats=[ThreatItem(ip="198.51.100.9", type="Scanner", severity=SeverityEnum.HIGH)]
    )
    database = MagicMock()
    firewall = MagicMock(spec=FirewallAdapter)
    geoip = MagicMock(spec=GeoIPProvider)
    analyzer = SOCAnalyzer(
        detector=detector,
        fallback=HeuristicFallbackAnalyzer(),
        sanitizer=LogSanitizer(),
        database=database,
        firewall=firewall,
        geoip=geoip,
        whitelist=set(),
        ban_time_hours=1,
        **mode,
    )

    result = analyzer.process({"198.51.100.9": ["Failed password from 198.51.100.9"]})

    assert result["actions"] == ["Simulated: 198.51.100.9 - Scanner"]
    firewall.block_ip.assert_not_called()
    database.record_threat.assert_not_called()
    geoip.get_country.assert_not_called()
