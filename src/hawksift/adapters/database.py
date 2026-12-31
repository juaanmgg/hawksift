"""SQLite persistence of threats."""

import ipaddress
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from hawksift.domain.models import LEGACY_SEVERITY_ALIASES

LOGGER = logging.getLogger(__name__)

# Schema used up to 0.3.0, with Spanish names: (old column, new column).
_LEGACY_TABLE = "amenazas"
_LEGACY_COLUMNS = (
    ("fecha", "detected_at"),
    ("pais", "country"),
    ("tipo", "type"),
    ("severidad", "severity"),
    ("expira_en", "expires_at"),
    ("activo", "active"),
)
_LEGACY_INDEXES = ("idx_amenazas_expiracion", "idx_amenazas_ip_activa")
# Values HawkSift itself wrote in Spanish; anything an LLM wrote is left as it is.
_LEGACY_VALUES = {
    "severity": LEGACY_SEVERITY_ALIASES,
    "type": {"Fuerza Bruta SSH": "SSH Brute Force"},
    "country": {"Desconocido": "Unknown"},
}


class DatabaseManager:
    """Manages the threat lifecycle in SQLite."""

    def __init__(self, db_path: str = "threat_intel.db") -> None:
        self.db_path = db_path
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            self._migrate_legacy_schema(conn)
            conn.execute(
                """CREATE TABLE IF NOT EXISTS threats
                (id INTEGER PRIMARY KEY, detected_at TEXT, ip TEXT, country TEXT,
                 type TEXT, severity TEXT, expires_at TEXT, active INTEGER)"""
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_threats_expiry ON threats (active, expires_at)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_active_ip ON threats (ip, active)")

    @staticmethod
    def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        return row is not None

    def _migrate_legacy_schema(self, conn: sqlite3.Connection) -> None:
        """Renames the 0.3.0 Spanish table, columns and values in place (idempotent)."""
        if not self._table_exists(conn, _LEGACY_TABLE) or self._table_exists(conn, "threats"):
            return
        for index in _LEGACY_INDEXES:
            conn.execute(f"DROP INDEX IF EXISTS {index}")
        conn.execute(f"ALTER TABLE {_LEGACY_TABLE} RENAME TO threats")
        for old, new in _LEGACY_COLUMNS:
            conn.execute(f"ALTER TABLE threats RENAME COLUMN {old} TO {new}")
        for column, values in _LEGACY_VALUES.items():
            for old, new in values.items():
                conn.execute(f"UPDATE threats SET {column} = ? WHERE {column} = ?", (new, old))
        LOGGER.info("Database migrated to the English schema", extra={"path": self.db_path})

    @staticmethod
    def _now_utc() -> datetime:
        return datetime.now(timezone.utc)

    def record_threat(
        self, ip: str, country: str, threat_type: str, severity: str, ban_time_hours: float
    ) -> bool:
        """Writes the active row of a block; ``False`` if there was one and it was renewed."""
        detected_at = self._now_utc()
        expires_at = detected_at + timedelta(hours=ban_time_hours)
        with self._connection() as conn:
            updated = conn.execute(
                """UPDATE threats SET detected_at = ?, country = ?, type = ?, severity = ?,
                expires_at = ?, active = 1 WHERE ip = ? AND active = 1""",
                (
                    detected_at.isoformat(),
                    country,
                    threat_type,
                    severity,
                    expires_at.isoformat(),
                    ip,
                ),
            ).rowcount
            if not updated:
                conn.execute(
                    "INSERT INTO threats "
                    "(detected_at, ip, country, type, severity, expires_at, active) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1)",
                    (
                        detected_at.isoformat(),
                        ip,
                        country,
                        threat_type,
                        severity,
                        expires_at.isoformat(),
                    ),
                )
        return not updated

    def forget_block(self, ip: str) -> None:
        """Deletes the active row of a block that did not happen."""
        with self._connection() as conn:
            conn.execute("DELETE FROM threats WHERE ip = ? AND active = 1", (ip,))

    def set_expiry(self, ip: str, hours: float) -> None:
        """Makes the active row of ``ip`` expire ``hours`` from now."""
        expires_at = self._now_utc() + timedelta(hours=hours)
        with self._connection() as conn:
            conn.execute(
                "UPDATE threats SET expires_at = ? WHERE ip = ? AND active = 1",
                (expires_at.isoformat(), ip),
            )

    def set_country(self, ip: str, country: str) -> None:
        """Completes the active row of ``ip``."""
        with self._connection() as conn:
            conn.execute(
                "UPDATE threats SET country = ? WHERE ip = ? AND active = 1", (country, ip)
            )

    def is_actively_blocked(self, ip: str) -> bool:
        """Tells whether the IP has an active, unexpired block."""
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return False
        with self._connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM threats WHERE ip = ? AND active = 1 AND expires_at > ? LIMIT 1",
                (ip, self._now_utc().isoformat()),
            ).fetchone()
        return row is not None

    def get_expired_ips(self) -> list[str]:
        now = self._now_utc().isoformat()
        with self._connection() as conn:
            cursor = conn.execute(
                """SELECT DISTINCT threat.ip FROM threats AS threat
                WHERE threat.active = 1 AND threat.expires_at <= ?
                AND NOT EXISTS (
                    SELECT 1 FROM threats AS current
                    WHERE current.ip = threat.ip AND current.active = 1
                    AND current.expires_at > ?
                )""",
                (now, now),
            )
            return [row[0] for row in cursor.fetchall()]

    def mark_unblocked(self, ip: str) -> bool:
        """``False`` if there was no expired row: ``ip`` was blocked again meanwhile."""
        with self._connection() as conn:
            updated = conn.execute(
                "UPDATE threats SET active = 0 WHERE ip = ? AND active = 1 AND expires_at <= ?",
                (ip, self._now_utc().isoformat()),
            ).rowcount
        return updated > 0
