"""Local fallback engine for high-certainty signals."""

import ipaddress
import re
from collections.abc import Mapping, Sequence

from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.services.attempts import count_attempts
from hawksift.services.collector import WEB_ERROR_PATTERN
from hawksift.services.log_lines import LineKind, parse_line


class HeuristicFallbackAnalyzer:
    """Classifies attack signatures without depending on an external provider."""

    _web_signature = re.compile(f"({WEB_ERROR_PATTERN})", re.IGNORECASE)

    def __init__(self, ssh_threshold: int = 3) -> None:
        if ssh_threshold <= 0:
            raise ValueError("ssh_threshold must be positive")
        self.ssh_threshold = ssh_threshold

    def analyze(self, logs_by_ip: Mapping[str, Sequence[str]]) -> ThreatReport:
        threats: list[ThreatItem] = []
        for ip, lines in logs_by_ip.items():
            parsed = [(found, line) for line in lines if (found := parse_line(line)) is not None]
            ssh_count = count_attempts(
                found for found, _ in parsed if found.kind is LineKind.SSH_FAILURE
            )
            web_count = sum(
                found.kind is LineKind.WEB and bool(self._web_signature.search(line))
                for found, line in parsed
            )
            if ssh_count:
                severity = (
                    SeverityEnum.HIGH if ssh_count >= self.ssh_threshold else SeverityEnum.MEDIUM
                )
                try:
                    parsed_ip = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                threats.append(ThreatItem(ip=parsed_ip, type="SSH Brute Force", severity=severity))
            elif web_count:
                try:
                    parsed_ip = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                threats.append(
                    ThreatItem(
                        ip=parsed_ip,
                        type="Web Scanner / Probing",
                        severity=SeverityEnum.MEDIUM,
                    )
                )
        return ThreatReport(threats=threats)
