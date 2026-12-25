"""One analysis cycle: the same for monitoring and for the benchmark."""

from collections.abc import Callable, Iterable, Mapping

from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.candidates import CandidateSelector
from hawksift.services.collector import collect_suspicious_logs
from hawksift.services.correlation import LongTermCorrelator


def run_analysis_cycle(
    lines: Iterable[str],
    selector: CandidateSelector,
    analyzer: SOCAnalyzer,
    correlator: LongTermCorrelator | None = None,
    on_unknown: Callable[[str], None] | None = None,
) -> Mapping[str, list[str]] | None:
    """Groups the window, adds what the long correlation sees and analyzes it once.

    Short-window IPs keep their lines; long-correlation IPs bring their samples and a
    context note. Both go through the same filters (whitelist, active block and
    cooldown). ``on_unknown`` receives the suspicious lines whose IP cannot be trusted.
    """
    candidates = selector.select(collect_suspicious_logs(lines, on_unknown))
    context: dict[str, str] = {}
    if correlator is not None:
        findings = correlator.findings()
        extra = selector.select(
            {ip: finding.lines for ip, finding in findings.items() if ip not in candidates},
            min_lines=1,
        )
        candidates.update(extra)
        context = {ip: findings[ip].note for ip in candidates if ip in findings}
    if not candidates:
        return None
    result = analyzer.process(candidates, context) if context else analyzer.process(candidates)
    selector.mark_sent(candidates)
    if correlator is not None:
        correlator.mark_reported(context)
    return result
