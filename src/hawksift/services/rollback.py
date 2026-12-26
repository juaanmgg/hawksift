"""Rollback worker for expired rules."""

import logging
from threading import Event, Thread, current_thread

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter

LOGGER = logging.getLogger(__name__)


class RollbackWorker:
    """Periodically unblocks expired IPs in a daemon thread."""

    def __init__(
        self,
        database: DatabaseManager,
        firewall: FirewallAdapter,
        interval: float = 60.0,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be positive")
        self.database = database
        self.firewall = firewall
        self.interval = interval
        self._stop_event = Event()
        self._thread: Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = Thread(target=self._run, name="rollback-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread is not current_thread():
            self._thread.join(timeout=self.interval + 1)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._process_expired()
            except Exception:
                LOGGER.exception("Rollback failed; it will be retried on the next pass")
            self._stop_event.wait(self.interval)

    def _process_expired(self) -> None:
        for ip in self.database.get_expired_ips():
            removed = self.firewall.unblock_ip(ip)
            if not removed:
                LOGGER.error("Could not unblock expired IP", extra={"ip": ip})
            elif self.database.mark_unblocked(ip):
                LOGGER.info("IP unblocked after expiring", extra={"ip": ip})
                continue
            # A command that fails may have removed the rule too.
            if self.database.is_actively_blocked(ip):
                self._restore(ip)

    def _restore(self, ip: str) -> None:
        """The analysis blocked ``ip`` again just before its old rule, the same, was removed."""
        if self.firewall.block_ip(ip):
            LOGGER.info("IP blocked again while its old block expired", extra={"ip": ip})
            if not self.database.is_actively_blocked(ip):  # refused meanwhile to who asked for it
                self.firewall.unblock_ip(ip)
                if self.database.is_actively_blocked(ip):  # and blocked again just before that
                    self._restore(ip)
        else:  # without a rule it cannot be taken as blocked
            self.database.set_expiry(ip, 0)
            LOGGER.error("Could not restore the block of an IP", extra={"ip": ip})
