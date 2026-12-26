"""Orchestration of the LLM analysis and its heuristic fallback."""

import logging
import time
from collections.abc import Iterable, Mapping, Sequence

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import UNKNOWN_COUNTRY, GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatReport
from hawksift.domain.ports import ThreatDetector
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.whitelist import IPAddress, Whitelist, normalize_ip

LOGGER = logging.getLogger(__name__)

# Looking up countries stops here in each cycle, so a provider that does not answer cannot
# hold the next analysis. The countries left stay as unknown.
LOOKUP_SECONDS = 10.0


class SOCAnalyzer:
    """Analyzes evidence with an LLM and switches to the fallback on inference failures.

    With ``detector=None`` there is no LLM: the heuristic engine is used directly.
    """

    def __init__(
        self,
        detector: ThreatDetector | None,
        fallback: HeuristicFallbackAnalyzer,
        sanitizer: LogSanitizer,
        database: DatabaseManager,
        firewall: FirewallAdapter,
        geoip: GeoIPProvider | None,
        whitelist: Whitelist | Iterable[str],
        ban_time_hours: int,
        auto_block: bool = False,
        dry_run: bool = False,
        min_severity: SeverityEnum = SeverityEnum.MEDIUM,
    ) -> None:
        self.detector = detector
        self.fallback = fallback
        self.sanitizer = sanitizer
        self.database = database
        self.firewall = firewall
        self.geoip = geoip
        self.whitelist = whitelist if isinstance(whitelist, Whitelist) else Whitelist(whitelist)
        self.ban_time_hours = ban_time_hours
        self.auto_block = auto_block
        self.dry_run = dry_run
        self.min_severity = min_severity

    def analyze(
        self,
        raw_logs: Mapping[str, Sequence[str]],
        context: Mapping[str, str] | None = None,
    ) -> ThreatReport:
        """Sanitizes, aggregates and classifies logs with a resilient fallback.

        ``context`` holds HawkSift's notes per IP (see ``LogSanitizer``); the heuristic
        engine does not use them.
        """
        if self.detector is None:
            return self.fallback.analyze(raw_logs)
        safe_logs = {ip: list(lines) for ip, lines in raw_logs.items()}
        evidence = self.sanitizer.wrap_untrusted_content(safe_logs, context)
        try:
            return self.detector.analyze(evidence)
        except Exception as error:
            LOGGER.warning(
                "LLM unreachable or quota exceeded. Switching to the heuristic fallback engine.",
                extra={"error": str(error)},
            )
        # Outside the ``except``: if the fallback fails, its traceback must not carry the
        # LLM error, which may contain the API key.
        return self.fallback.analyze(raw_logs)

    @staticmethod
    def _evidence_ips(raw_logs: Mapping[str, Sequence[str]]) -> set[IPAddress]:
        """Normalized IPs present as keys of the evidence."""
        return {address for key in raw_logs if (address := normalize_ip(key)) is not None}

    def process(
        self,
        raw_logs: Mapping[str, Sequence[str]],
        context: Mapping[str, str] | None = None,
    ) -> dict[str, list[str]]:
        """Processes validated threats and applies the configured response.

        Only IPs that appear as keys of ``raw_logs`` are acted on: an IP proposed by the
        LLM (or by the fallback) that is not in the evidence is discarded, so that a
        prompt injection cannot trigger arbitrary blocks.
        """
        actions: list[str] = []
        blocked: list[str] = []
        evidence_ips = self._evidence_ips(raw_logs)
        for threat in self.analyze(raw_logs, context).threats:
            address = normalize_ip(threat.ip)
            if address is None or address not in evidence_ips:
                actions.append(f"Discarded (not in the evidence): {threat.ip}")
                LOGGER.warning(
                    "IP proposed by the analyzer discarded: it is not in the evidence",
                    extra={"ip": str(threat.ip), "type": threat.type},
                )
                continue
            ip = str(address)
            if ip in self.whitelist:
                actions.append(f"Ignored (whitelist): {ip}")
                continue
            if threat.severity.rank < self.min_severity.rank:
                actions.append(
                    f"Ignored (severity {threat.severity.value} < minimum "
                    f"{self.min_severity.value}): {ip}"
                )
                LOGGER.info(
                    "Threat below the minimum severity",
                    extra={
                        "ip": ip,
                        "severity": threat.severity.value,
                        "min_severity": self.min_severity.value,
                    },
                )
                continue
            if self.dry_run or not self.auto_block:
                actions.append(f"Simulated: {ip} - {threat.type}")
                LOGGER.info("Simulated action", extra={"ip": ip, "type": threat.type})
                continue

            if not self.firewall.block_ip(ip):
                actions.append(f"Firewall error: {ip}")
                continue
            self.database.record_threat(
                ip,
                UNKNOWN_COUNTRY,
                threat.type,
                threat.severity.value,
                self.ban_time_hours,
            )
            blocked.append(ip)
            actions.append(f"Blocked: {ip} - {threat.type}")
            LOGGER.info(
                "IP blocked",
                extra={"ip": ip, "severity": threat.severity.value},
            )
        self._look_up_countries(blocked)
        return {"actions": actions}

    def _look_up_countries(self, ips: Iterable[str]) -> None:
        """Completes the rows of IPs that are already blocked, if GeoIP is on."""
        if self.geoip is None:
            return
        deadline = time.monotonic() + LOOKUP_SECONDS
        for ip in ips:
            if time.monotonic() >= deadline:
                LOGGER.warning("GeoIP is slow: some countries stay as %s", UNKNOWN_COUNTRY)
                return
            country = self.geoip.get_country(ip)
            self.database.set_country(ip, country)
            LOGGER.info("Country of the blocked IP", extra={"ip": ip, "country": country})


AnalyzerService = SOCAnalyzer
