"""HTTPS GeoIP provider with retries and a thread-safe cache."""

import ipaddress
import json
import logging
import threading
import time
from abc import ABC, abstractmethod
from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

LOGGER = logging.getLogger(__name__)

UNKNOWN_COUNTRY = "Unknown"

# The answer comes from a third party: a normal one is about 1 KB.
_MAX_ANSWER_BYTES = 64 * 1024
_MAX_COUNTRY_LENGTH = 100


class GeoIPProvider(ABC):
    """Interface to resolve the country of an IP address."""

    @abstractmethod
    def get_country(self, ip: str) -> str:
        """Returns the country, or ``UNKNOWN_COUNTRY`` if it cannot be resolved."""


class HTTPXGeoIPAdapter(GeoIPProvider):
    """Queries a GeoIP provider over HTTPS and caches the results."""

    def __init__(
        self,
        base_url: str = "https://ipwhois.app/json",
        ttl_seconds: float = 3600.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("The GeoIP provider must use HTTPS")
        if ttl_seconds < 0:
            raise ValueError("The TTL must not be negative")
        self.base_url = base_url.rstrip("/")
        self.ttl_seconds = ttl_seconds
        self._client = client or httpx.Client(timeout=3.0, verify=True)
        self._owns_client = client is None
        self._cache: dict[str, tuple[float, str]] = {}
        self._cache_lock = threading.Lock()

    @retry(
        retry=retry_if_exception_type(httpx.TransportError),
        wait=wait_exponential(multiplier=1, min=1, max=4),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def _fetch_country(self, ip: str) -> str:
        # Uncompressed and read in parts, so that it cannot fill the memory.
        headers = {"Accept-Encoding": "identity"}
        body = b""
        with self._client.stream("GET", f"{self.base_url}/{ip}", headers=headers) as response:
            response.raise_for_status()
            if "Content-Encoding" in response.headers:
                raise ValueError("The GeoIP response is compressed")
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _MAX_ANSWER_BYTES:
                    raise ValueError("The GeoIP response is too long")
        payload: Any = json.loads(body)
        if not isinstance(payload, dict):
            raise ValueError("The GeoIP response is not a JSON object")
        country = payload.get("country")
        if not isinstance(country, str) or not country.isprintable():
            return UNKNOWN_COUNTRY
        return country if 0 < len(country) <= _MAX_COUNTRY_LENGTH else UNKNOWN_COUNTRY

    def get_country(self, ip: str) -> str:
        try:
            normalized_ip = str(ipaddress.ip_address(ip))
        except ValueError:
            LOGGER.warning("Invalid IP for GeoIP: %s", ip)
            return UNKNOWN_COUNTRY

        now = time.monotonic()
        with self._cache_lock:
            cached = self._cache.get(normalized_ip)
            if cached and now - cached[0] < self.ttl_seconds:
                return cached[1]

        try:
            country = self._fetch_country(normalized_ip)
        except (httpx.HTTPError, ValueError, RecursionError):
            LOGGER.warning("Could not resolve GeoIP for %s after retrying", normalized_ip)
            country = UNKNOWN_COUNTRY

        with self._cache_lock:
            self._cache[normalized_ip] = (time.monotonic(), country)
        return country

    def close(self) -> None:
        """Closes the HTTP client created by the adapter."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "HTTPXGeoIPAdapter":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: Any,
    ) -> None:
        self.close()
