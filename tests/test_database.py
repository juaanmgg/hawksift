"""SQLite persistence (migrated from the legacy facade tests)."""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from hawksift.adapters.database import DatabaseManager


def test_database_manager_full_cycle(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.record_threat("1.1.1.1", "ES", "Brute Force", "High", ban_time_hours=1)
    db.record_threat("2.2.2.2", "US", "DDoS", "Medium", ban_time_hours=-1)
    db.record_threat("3.3.3.3", "RU", "Scanner", "Low", ban_time_hours=-5)

    expired = db.get_expired_ips()
    assert "1.1.1.1" not in expired
    assert {"2.2.2.2", "3.3.3.3"} <= set(expired)

    db.mark_unblocked("2.2.2.2")
    expired = db.get_expired_ips()
    assert "2.2.2.2" not in expired
    assert "3.3.3.3" in expired


def test_rollback_does_not_expire_ip_with_active_block(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.record_threat("1.1.1.1", "US", "Scanner", "Medium", ban_time_hours=-1)
    db.record_threat("1.1.1.1", "US", "Scanner", "High", ban_time_hours=1)

    assert db.get_expired_ips() == []


def test_record_threat_renews_active_block(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.record_threat("8.8.8.8", "US", "Scanner", "Medium", 1)
    db.record_threat("8.8.8.8", "US", "Scanner", "High", 2)

    with sqlite3.connect(tmp_path / "threats.db") as conn:
        total, severity = conn.execute(
            "SELECT COUNT(*), MAX(severity) FROM threats WHERE ip = ? AND active = 1",
            ("8.8.8.8",),
        ).fetchone()

    assert total == 1
    assert severity == "High"


def _create_legacy_database(path: str) -> None:
    """Schema and values written by HawkSift 0.3.0, with Spanish names."""
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            """CREATE TABLE amenazas
            (id INTEGER PRIMARY KEY, fecha TEXT, ip TEXT, pais TEXT,
             tipo TEXT, severidad TEXT, expira_en TEXT, activo INTEGER)"""
        )
        conn.execute("CREATE INDEX idx_amenazas_expiracion ON amenazas (activo, expira_en)")
        conn.execute("CREATE INDEX idx_amenazas_ip_activa ON amenazas (ip, activo)")
        conn.executemany(
            "INSERT INTO amenazas (fecha, ip, pais, tipo, severidad, expira_en, activo) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "2026-01-01T00:00:00+00:00",
                    "203.0.113.5",
                    "Desconocido",
                    "Fuerza Bruta SSH",
                    "Alta",
                    "2999-01-01T00:00:00+00:00",
                    1,
                ),
                (
                    "2026-01-01T00:00:00+00:00",
                    "203.0.113.6",
                    "ES",
                    "Port Scan",
                    "Crítica",
                    "2000-01-01T00:00:00+00:00",
                    1,
                ),
                (
                    "2026-01-01T00:00:00+00:00",
                    "203.0.113.7",
                    "FR",
                    "Scanner",
                    "Baja",
                    "2000-01-01T00:00:00+00:00",
                    0,
                ),
            ],
        )


def test_legacy_spanish_database_is_migrated_in_place(tmp_path) -> None:
    path = str(tmp_path / "threat_intel.db")
    _create_legacy_database(path)

    db = DatabaseManager(path)

    assert db.is_actively_blocked("203.0.113.5")
    assert db.get_expired_ips() == ["203.0.113.6"]
    with closing(sqlite3.connect(path)) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
        rows = conn.execute(
            "SELECT ip, country, type, severity, active FROM threats ORDER BY ip"
        ).fetchall()
    assert "amenazas" not in tables
    assert {"threats", "idx_threats_expiry", "idx_threats_active_ip"} <= tables
    assert rows == [
        ("203.0.113.5", "Unknown", "SSH Brute Force", "High", 1),
        ("203.0.113.6", "ES", "Port Scan", "Critical", 1),
        ("203.0.113.7", "FR", "Scanner", "Low", 0),
    ]


def test_migration_is_idempotent_and_keeps_new_rows(tmp_path) -> None:
    path = str(tmp_path / "threat_intel.db")
    _create_legacy_database(path)
    DatabaseManager(path).record_threat("198.51.100.1", "ES", "Scanner", "Medium", 1)

    db = DatabaseManager(path)

    assert db.is_actively_blocked("198.51.100.1")
    assert db.is_actively_blocked("203.0.113.5")


def test_the_ban_time_is_in_hours(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    before = datetime.now(timezone.utc)
    db.record_threat("203.0.113.1", "ES", "Scanner", "Medium", 24)
    with db._connection() as connection:
        expires_at = connection.execute("SELECT expires_at FROM threats").fetchone()[0]

    ban = datetime.fromisoformat(expires_at) - before
    assert timedelta(hours=24) <= ban < timedelta(hours=24, minutes=1)
