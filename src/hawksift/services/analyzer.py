"""Orchestration of the LLM analysis and its heuristic fallback."""

import logging
from collections.abc import Iterable, Mapping, Sequence

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import UNKNOWN_COUNTRY, GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.domain.ports import ThreatDetector
from hawksift.services.countries import CountryRecorder
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.whitelist import IPAddress, Whitelist, normalize_ip

LOGGER = logging.getLogger(__name__)

# How long the row of a block lasts until the firewall confirms the rule. If HawkSift is cut
# in between, the row expires and the rollback removes the rule, if there is one.
UNCONFIRMED_HOURS = 2 / 60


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
        self.countries = CountryRecorder(geoip, database) if geoip else None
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
    def _reasons(
        raw_logs: Mapping[str, Sequence[str]], context: Mapping[str, str]
    ) -> dict[IPAddress, str]:
        """Why each IP of the evidence was analyzed. Only counts, never text of the log."""
        return {
            address: context.get(key) or f"{len(lines)} suspicious lines in the log"
            for key, lines in raw_logs.items()
            if (address := normalize_ip(key)) is not None
        }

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
        reasons = self._reasons(raw_logs, context or {})
        for threat in self.analyze(raw_logs, context).threats:
            address = normalize_ip(threat.ip)
            if address is None or address not in reasons:
                actions.append(f"Discarded (not in the evidence): {threat.ip}")
                LOGGER.warning(
                    "IP proposed by the analyzer discarded: it is not in the evidence",
                    extra={"ip": str(threat.ip), "type": threat.type},
                )
                continue
            ip = str(address)
            reason = reasons[address]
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
                        "type": threat.type,
                        "severity": threat.severity.value,
                        "min_severity": self.min_severity.value,
                        "reason": reason,
                    },
                )
                continue
            if self.dry_run or not self.auto_block:
                actions.append(f"Simulated: {ip} - {threat.type}")
                LOGGER.info("Simulated action", extra=self._details(ip, threat, reason))
                continue

            if self.database.is_actively_blocked(ip):  # twice in the report, for example
                actions.append(f"Already blocked: {ip}")
                continue
            if not self._block(ip, threat):
                actions.append(f"Firewall error: {ip}")
                LOGGER.error("Could not block the IP", extra=self._details(ip, threat, reason))
                continue
            blocked.append(ip)
            actions.append(f"Blocked: {ip} - {threat.type}")
            LOGGER.info("IP blocked", extra=self._details(ip, threat, reason))
        if self.countries and blocked:
            self.countries.add(blocked)
        return {"actions": actions}

    @staticmethod
    def _details(ip: str, threat: ThreatItem, reason: str) -> dict[str, str]:
        return {
            "ip": ip,
            "type": threat.type,
            "severity": threat.severity.value,
            "reason": reason,
        }

    def _block(self, ip: str, threat: ThreatItem) -> bool:
        """Blocks ``ip`` so that, wherever it is cut, a rule always has a row that undoes it."""
        row = (ip, UNKNOWN_COUNTRY, threat.type, threat.severity.value)
        is_new = self.database.record_threat(*row, UNCONFIRMED_HOURS)
        blocked = self.firewall.block_ip(ip)
        if blocked and self.database.record_threat(*row, self.ban_time_hours):
            # It took so long that the rollback closed the first row, and maybe removed the rule.
            blocked = self.firewall.block_ip(ip)
        if blocked:
            return True
        # ufw saves a rule before loading it, so a failure may leave the rule there.
        if self.firewall.undo_refused_block(ip) and is_new:
            self.database.forget_block(ip)
        else:  # the rollback insists until the rule is gone
            self.database.set_expiry(ip, 0)
        return False


AnalyzerService = SOCAnalyzer
