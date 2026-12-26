"""Records the country of blocked IPs without making the analysis wait."""

import logging
from collections.abc import Iterable
from queue import Full, Queue
from threading import Thread

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.geo import GeoIPProvider

LOGGER = logging.getLogger(__name__)

MAX_WAITING = 1000


class CountryRecorder:
    """Asks the GeoIP provider in its own daemon thread, one IP at a time.

    The provider is a third party: it can be slow, answer anything or not answer. The worst
    that can happen is that countries stay as unknown.
    """

    def __init__(self, geoip: GeoIPProvider, database: DatabaseManager) -> None:
        self.geoip = geoip
        self.database = database
        self._waiting: Queue[str] = Queue(maxsize=MAX_WAITING)
        self._thread = Thread(target=self._run, name="country-recorder", daemon=True)

    def add(self, ips: Iterable[str]) -> None:
        """Leaves ``ips``, already blocked and recorded, to be looked up."""
        for ip in ips:
            try:
                self._waiting.put_nowait(ip)
            except Full:
                LOGGER.warning("GeoIP is slow: some countries will not be recorded")
                break
        if not self._thread.is_alive():
            self._thread.start()

    def _run(self) -> None:
        while True:
            ip = self._waiting.get()
            try:
                country = self.geoip.get_country(ip)
                self.database.set_country(ip, country)
                LOGGER.info("Country of the blocked IP", extra={"ip": ip, "country": country})
            except Exception:
                LOGGER.exception("Could not record the country of an IP")
            finally:
                self._waiting.task_done()

    def wait(self) -> None:
        """Waits until every IP has been looked up."""
        self._waiting.join()
