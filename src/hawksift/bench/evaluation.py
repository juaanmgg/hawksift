"""Evaluation of detection on a labeled dataset.

The logs are replayed through the **same pipeline** as monitoring (collector, candidate
selector, ``SOCAnalyzer`` with automatic blocking) with a simulated clock, a firewall that
only takes notes and a temporary database. An IP counts as detected if the pipeline would
have blocked it with ``--auto-block``.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import UNKNOWN_COUNTRY, GeoIPProvider
from hawksift.bench.generator import Dataset, Label, LogEvent, Source
from hawksift.domain.models import SeverityEnum, ThreatReport
from hawksift.domain.ports import ThreatDetector
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.candidates import LOGIN_GRACE, CandidateSelector
from hawksift.services.correlation import LongTermCorrelator
from hawksift.services.cycle import run_analysis_cycle
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.monitor import WindowMonitor
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.whitelist import Whitelist

_MONTHS = {
    name: index + 1
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    )
}
_SYSLOG_TIME = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d) "
)
_ACCESS_TIME = re.compile(
    r"\[(?P<day>\d\d)/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d) "
    r"\+0000\]"
)
_TOLERANCE = 1e-9


# --- Loading a dataset written with ``generate`` ---------------------------------------


def _parse_time(line: str, source: Source, year: int) -> datetime:
    if source == "auth":
        match = _SYSLOG_TIME.match(line)
        if match is None:
            raise ValueError("auth.log line without a syslog date")
        year_value = year
    else:
        match = _ACCESS_TIME.search(line)
        if match is None:
            raise ValueError("access.log line without a date")
        year_value = int(match["year"])
    return datetime(
        year_value,
        _MONTHS[match["mon"]],
        int(match["day"]),
        int(match["h"]),
        int(match["m"]),
        int(match["s"]),
        tzinfo=timezone.utc,
    )


def load_dataset(directory: str | Path) -> Dataset:
    """Reads a dataset written by ``write_dataset`` (logs, labels and ``meta.json``)."""
    root = Path(directory)
    meta = json.loads((root / "meta.json").read_text(encoding="utf-8"))
    start = datetime.fromisoformat(meta["start"])
    dataset = Dataset(seed=int(meta["seed"]), start=start, duration=timedelta(hours=meta["hours"]))
    sources: tuple[Source, ...] = ("auth", "access")
    for source in sources:
        path = root / f"{source}.log"
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        for number, line in enumerate(lines, start=1):
            try:
                when = _parse_time(line, source, start.year)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            dataset.events.append(LogEvent(when, source, line))
    dataset.events.sort()
    for line in (root / "labels.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            dataset.labels.append(Label(**json.loads(line)))
    return dataset


# --- Replay through the real pipeline -----------------------------------------------------


class SimulatedClock:
    """Clock that advances with the timestamps of the logs."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class RecordingFirewall(FirewallAdapter):
    """Firewall that does not touch the system: it notes which IPs would have been blocked."""

    def __init__(self) -> None:
        self.blocked: list[str] = []

    def block_ip(self, ip: str) -> bool:
        self.blocked.append(ip)
        return True

    def unblock_ip(self, ip: str) -> bool:
        return True


class OfflineGeoIP(GeoIPProvider):
    """GeoIP that never goes to the network: the evaluation sends no data out."""

    def get_country(self, ip: str) -> str:
        return UNKNOWN_COUNTRY


class CountingDetector:
    """Wraps a detector to count calls and failures.

    An LLM failure makes ``SOCAnalyzer`` use the heuristic engine: without counting them,
    an evaluation with the LLM down would look like an evaluation of the LLM.
    """

    def __init__(self, inner: ThreatDetector) -> None:
        self.inner = inner
        self.calls = 0
        self.failures = 0

    def analyze(self, evidence: str) -> ThreatReport:
        self.calls += 1
        try:
            return self.inner.analyze(evidence)
        except Exception:
            self.failures += 1
            raise


@dataclass(frozen=True)
class ReplaySettings:
    """The same parameters as monitoring, with their defaults."""

    threshold: int = 3
    window_seconds: int = 60
    cooldown_seconds: int | None = None
    interval_seconds: float | None = None  # None: the same default as monitoring
    long_window_seconds: float = 6 * 3600.0
    slow_threshold: int = 10
    campaign_min_ips: int = 10
    min_severity: SeverityEnum = SeverityEnum.MEDIUM
    whitelist: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReplayOutcome:
    blocked: frozenset[str]
    analysis_cycles: int
    detector_calls: int
    detector_failures: int = 0


def replay(
    events: Sequence[LogEvent],
    detector: ThreatDetector | None,
    settings: ReplaySettings | None = None,
) -> ReplayOutcome:
    """Replays the events and returns the IPs the pipeline would have blocked."""
    settings = settings or ReplaySettings()
    if not events:
        return ReplayOutcome(frozenset(), 0, 0)
    counting = CountingDetector(detector) if detector is not None else None
    firewall = RecordingFirewall()
    whitelist = Whitelist(settings.whitelist)
    cycles = 0
    with tempfile.TemporaryDirectory(prefix="hawksift-eval-") as tmp:
        database = DatabaseManager(str(Path(tmp) / "eval.db"))
        clock = SimulatedClock(events[0].timestamp.timestamp())
        analyzer = SOCAnalyzer(
            counting,
            HeuristicFallbackAnalyzer(settings.threshold),
            LogSanitizer(),
            database,
            firewall,
            OfflineGeoIP(),
            whitelist,
            ban_time_hours=24,
            auto_block=True,
            min_severity=settings.min_severity,
        )
        selector = CandidateSelector(
            database,
            settings.threshold,
            settings.cooldown_seconds or settings.window_seconds,
            clock=clock,
            whitelist=whitelist,
            login_grace_seconds=LOGIN_GRACE,
        )

        correlator = LongTermCorrelator(
            long_window_seconds=settings.long_window_seconds,
            slow_threshold=settings.slow_threshold,
            campaign_min_ips=settings.campaign_min_ips,
            grace_seconds=settings.window_seconds,
            clock=clock,
        )

        def cycle(lines: Iterable[str]) -> None:
            nonlocal cycles
            if run_analysis_cycle(lines, selector, analyzer, correlator) is not None:
                cycles += 1

        monitor = WindowMonitor(
            cycle,
            window_seconds=settings.window_seconds,
            interval=settings.interval_seconds,
            clock=clock,
            pending=selector.has_waiting,
        )
        interval = monitor.interval
        next_tick = clock.now + interval
        for event in events:
            moment = event.timestamp.timestamp()
            # Idle ticks, like the ones the tailer triggers when no lines arrive.
            while next_tick < moment:
                clock.now = next_tick
                monitor.tick()
                next_tick += interval
            clock.now = moment
            correlator.observe(event.line)
            selector.observe(event.line)
            monitor.add_line(event.line)
        end = clock.now + max(settings.window_seconds, 2 * LOGIN_GRACE) + 2 * interval
        while next_tick <= end:
            clock.now = next_tick
            monitor.tick()
            next_tick += interval
    if counting is None:
        return ReplayOutcome(frozenset(firewall.blocked), cycles, 0)
    return ReplayOutcome(frozenset(firewall.blocked), cycles, counting.calls, counting.failures)


# --- Metrics ----------------------------------------------------------------------------


@dataclass(frozen=True)
class ScenarioResult:
    scenario: str
    malicious: bool
    total: int
    flagged: int


@dataclass
class EvaluationResult:
    """Per-IP figures: a flagged malicious IP is a hit; a flagged legitimate one, a false positive."""

    detector: str
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    analysis_cycles: int
    detector_calls: int
    detector_failures: int = 0
    scenarios: list[ScenarioResult] = field(default_factory=list)
    false_positive_ips: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        """With no flagged IP there are no false alarms: it is 1."""
        flagged = self.true_positives + self.false_positives
        return self.true_positives / flagged if flagged else 1.0

    @property
    def recall(self) -> float:
        malicious = self.true_positives + self.false_negatives
        return self.true_positives / malicious if malicious else 1.0

    @property
    def f1(self) -> float:
        total = self.precision + self.recall
        return 2 * self.precision * self.recall / total if total else 0.0

    @property
    def false_positive_rate(self) -> float:
        benign = self.false_positives + self.true_negatives
        return self.false_positives / benign if benign else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positives": self.false_positives,
            "false_positive_rate": round(self.false_positive_rate, 4),
            "true_positives": self.true_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "analysis_cycles": self.analysis_cycles,
            "detector_calls": self.detector_calls,
            "detector_failures": self.detector_failures,
            "scenarios": {item.scenario: asdict(item) for item in self.scenarios},
            "false_positive_ips": self.false_positive_ips,
        }


def score(labels: Sequence[Label], flagged: Iterable[str], detector: str = "") -> EvaluationResult:
    """Compares the flagged IPs with the labels."""
    flagged_set = set(flagged)
    by_scenario: dict[str, list[Label]] = {}
    for label in labels:
        by_scenario.setdefault(label.scenario, []).append(label)
    malicious = {label.ip for label in labels if label.malicious}
    benign = {label.ip for label in labels if not label.malicious}
    return EvaluationResult(
        detector=detector,
        true_positives=len(malicious & flagged_set),
        false_positives=len(benign & flagged_set),
        false_negatives=len(malicious - flagged_set),
        true_negatives=len(benign - flagged_set),
        analysis_cycles=0,
        detector_calls=0,
        scenarios=[
            ScenarioResult(
                scenario=name,
                malicious=items[0].malicious,
                total=len(items),
                flagged=sum(item.ip in flagged_set for item in items),
            )
            for name, items in sorted(by_scenario.items())
        ],
        false_positive_ips=sorted(benign & flagged_set),
    )


def evaluate(
    dataset: Dataset,
    detector: ThreatDetector | None,
    name: str,
    settings: ReplaySettings | None = None,
) -> EvaluationResult:
    """Replays the dataset and computes its metrics."""
    outcome = replay(dataset.events, detector, settings)
    result = score(dataset.labels, outcome.blocked, name)
    result.analysis_cycles = outcome.analysis_cycles
    result.detector_calls = outcome.detector_calls
    result.detector_failures = outcome.detector_failures
    return result


# --- Report and regression ----------------------------------------------------------------


def format_report(result: EvaluationResult) -> str:
    """Table readable in the terminal."""
    malicious = result.true_positives + result.false_negatives
    benign = result.false_positives + result.true_negatives
    lines = [
        f'Evaluation with "{result.detector}": {malicious + benign} IPs, {malicious} malicious',
        "",
        f"  Precision          {result.precision:6.1%}",
        f"  Recall             {result.recall:6.1%}",
        f"  F1                 {result.f1:6.1%}",
        f"  False positives    {result.false_positives:>6}  "
        f"({result.false_positive_rate:.1%} of the legitimate IPs)",
        f"  Analyzed cycles    {result.analysis_cycles:>6}",
        f"  LLM calls          {result.detector_calls:>6}",
        f"  LLM failures       {result.detector_failures:>6}  (the heuristic engine decided in "
        "those cycles)",
        "",
        f"  {'Scenario':<22}{'Type':<12}{'IPs':>5}{'Flagged':>11}",
    ]
    for item in result.scenarios:
        kind = "malicious" if item.malicious else "legitimate"
        lines.append(f"  {item.scenario:<22}{kind:<12}{item.total:>5}{item.flagged:>11}")
    if result.false_positive_ips:
        lines += ["", "  False positives: " + ", ".join(result.false_positive_ips)]
    return "\n".join(lines)


def compare_with_baseline(result: Mapping[str, Any], baseline: Mapping[str, Any]) -> list[str]:
    """Returns the figures that are worse than the baseline (empty if none)."""
    regressions: list[str] = []
    for metric in ("precision", "recall"):
        if result[metric] < baseline[metric] - _TOLERANCE:
            regressions.append(f"{metric}: {baseline[metric]} → {result[metric]}")
    if result["false_positives"] > baseline["false_positives"]:
        regressions.append(
            f"false_positives: {baseline['false_positives']} → {result['false_positives']}"
        )
    for name, expected in baseline.get("scenarios", {}).items():
        current = result["scenarios"].get(name)
        if current is None:
            regressions.append(f"scenario {name}: no longer in the dataset")
            continue
        worse = (
            current["flagged"] < expected["flagged"]
            if expected["malicious"]
            else current["flagged"] > expected["flagged"]
        )
        if worse:
            regressions.append(
                f"scenario {name}: {expected['flagged']} → {current['flagged']} flagged"
            )
    return regressions


def format_comparison(results: Sequence[EvaluationResult]) -> str:
    """Compact table to compare several analyzers on the same dataset."""
    width = max(len("Analyzer"), *(len(result.detector) for result in results)) + 2
    lines = [
        "Comparison",
        f"  {'Analyzer':<{width}}{'Precision':>10}{'Recall':>8}{'F1':>8}{'FP':>5}"
        f"{'Calls':>10}{'Failures':>9}",
    ]
    for result in results:
        lines.append(
            f"  {result.detector:<{width}}{result.precision:>10.1%}{result.recall:>8.1%}"
            f"{result.f1:>8.1%}{result.false_positives:>5}{result.detector_calls:>10}"
            f"{result.detector_failures:>9}"
        )
    return "\n".join(lines)
