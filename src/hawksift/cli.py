"""CLI entry point of the modular analyzer."""

import argparse
import json
import logging
import os
import signal
import sys
from types import FrameType
from typing import NoReturn, cast

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall import NetshAdapter, UfwAdapter
from hawksift.adapters.geo import HTTPXGeoIPAdapter
from hawksift.adapters.journal import JournalTailer, JournalUnavailableError
from hawksift.bench import generate_dataset, write_dataset
from hawksift.bench.evaluation import (
    ReplaySettings,
    compare_with_baseline,
    evaluate,
    format_comparison,
    format_report,
    load_dataset,
)
from hawksift.common.logging import setup_logging
from hawksift.domain.models import SeverityEnum
from hawksift.providers import (
    Credentials,
    LLMSpec,
    build_detector,
    close_detector,
    parse_llm_spec,
)
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.candidates import LOGIN_GRACE, CandidateSelector
from hawksift.services.collector import UnknownFormatNotice
from hawksift.services.correlation import LongTermCorrelator
from hawksift.services.cycle import run_analysis_cycle
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.log_lines import LogSafetyCheck, UnsafeLogError
from hawksift.services.monitor import WindowMonitor
from hawksift.services.rollback import RollbackWorker
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.tailer import LogTailer
from hawksift.services.whitelist import Whitelist, WhitelistError

LOGGER = logging.getLogger(__name__)


class GracefulShutdown(BaseException):
    """Internal signal to leave the main loop with exit code zero.

    It inherits from ``BaseException``, like ``KeyboardInterrupt``, so the services'
    ``except Exception`` blocks (e.g. the LLM fallback) do not swallow it if SIGTERM
    arrives while a cycle is being processed.
    """


def _positive_integer(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


DEFAULT_WHITELIST = "whitelist.txt"

LLM_HELP = (
    "provider[:model]: heuristic (no LLM), groq, ollama, lmstudio, openrouter or "
    "custom (with --llm-url). E.g.: ollama:qwen3.5:9b, groq:openai/gpt-oss-120b"
)


def _add_llm_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--groq-key", default=os.getenv("GROQ_API_KEY"))
    parser.add_argument("--llm-url", help="OpenAI-compatible base URL; replaces the provider's")
    parser.add_argument(
        "--llm-key",
        default=os.getenv("LLM_API_KEY"),
        help="key for providers other than Groq (or the LLM_API_KEY variable)",
    )
    parser.add_argument(
        "--llm-timeout",
        type=_positive_float,
        default=60.0,
        help="seconds to wait for the LLM's response (default: 60)",
    )


def _severity(value: str) -> str:
    try:
        SeverityEnum.parse(value)
    except ValueError:
        choices = ", ".join(severity.value for severity in SeverityEnum)
        raise argparse.ArgumentTypeError(f"invalid severity {value!r} (use: {choices})") from None
    return value


def _add_min_severity_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--min-severity",
        type=_severity,
        default=SeverityEnum.MEDIUM.value,
        metavar="{" + ",".join(severity.value for severity in SeverityEnum) + "}",
        help="minimum severity to block (default: Medium)",
    )


def resolve_min_severity(value: str) -> SeverityEnum:
    """Parses ``--min-severity`` and warns if it uses a Spanish value from 0.3.0."""
    severity = SeverityEnum.parse(value)
    if SeverityEnum.is_legacy(value):
        LOGGER.warning(
            "--min-severity %s is deprecated and will stop working in 0.5: use %s",
            value,
            severity.value,
        )
    return severity


def _credentials(args: argparse.Namespace) -> Credentials:
    return Credentials(
        groq_key=args.groq_key,
        llm_key=args.llm_key,
        llm_url=args.llm_url,
        timeout=args.llm_timeout,
    )


def _add_long_term_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--long-window-hours",
        type=_positive_float,
        default=6.0,
        help="hours remembered by the slow and distributed attack correlation (default: 6)",
    )
    parser.add_argument(
        "--slow-threshold",
        type=_positive_integer,
        default=10,
        help="failed SSH attempts from one IP in the long window to treat it as a slow attack "
        "(default: 10)",
    )
    parser.add_argument(
        "--campaign-min-ips",
        type=_positive_integer,
        default=10,
        help="distinct IPs failing against the same SSH user to treat them as a "
        "distributed campaign (default: 10)",
    )


def build_correlator(args: argparse.Namespace) -> LongTermCorrelator:
    """Long correlation from the CLI flags; the grace period is the short window."""
    return LongTermCorrelator(
        long_window_seconds=args.long_window_hours * 3600,
        slow_threshold=args.slow_threshold,
        campaign_min_ips=args.campaign_min_ips,
        grace_seconds=args.window_seconds,
    )


SUBCOMMANDS_EPILOG = (
    "Other subcommands: 'generate' creates labeled synthetic scenarios for the benchmark "
    "and 'evaluate' measures detection on them (python -m hawksift.cli <subcommand> "
    "--help). Without a subcommand, or with 'watch', it monitors the log given with --log "
    "or the systemd journal with --journal."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli",
        description="Modular SOC log analyzer",
        epilog=SUBCOMMANDS_EPILOG,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--log", help="log file to follow (auth.log, access.log...)")
    source.add_argument(
        "--journal",
        action="store_true",
        help="follow the systemd journal with journalctl instead of a file",
    )
    parser.add_argument(
        "--journal-unit",
        action="append",
        default=[],
        metavar="UNIT",
        help="with --journal, only read this systemd unit (repeatable, e.g. ssh)",
    )
    parser.add_argument(
        "--llm",
        type=parse_llm_spec,
        default=LLMSpec("heuristic"),
        help=f"{LLM_HELP} (default: heuristic, no network)",
    )
    _add_llm_options(parser)
    parser.add_argument(
        "--whitelist",
        help="file with the IPs and CIDR ranges that are never blocked, one per line "
        f"(default: {DEFAULT_WHITELIST}). It must exist if you give it or use --auto-block, "
        "which also requires every line to be valid",
    )
    parser.add_argument(
        "--db",
        default="threat_intel.db",
        help="path of the SQLite database (default: threat_intel.db)",
    )
    parser.add_argument(
        "--geoip",
        action="store_true",
        help="after blocking an IP, send it to ipwhois.app to record its country "
        "(default: off, nothing is sent)",
    )
    parser.add_argument("--ban-time", type=_positive_integer, default=24)
    parser.add_argument("--threshold", type=_positive_integer, default=3)
    parser.add_argument("--window-seconds", type=_positive_integer, default=60)
    parser.add_argument(
        "--cooldown-seconds",
        type=_positive_integer,
        default=None,
        help="seconds before resending an IP already analyzed (default: --window-seconds)",
    )
    _add_long_term_options(parser)
    _add_min_severity_option(parser)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--auto-block", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json-logs", action="store_true")
    return parser


def build_tailer(args: argparse.Namespace) -> LogTailer | JournalTailer:
    """Line source chosen on the command line: a file or the systemd journal."""
    if args.journal:
        return JournalTailer(units=args.journal_unit)
    return LogTailer(args.log)


def resolve_cooldown(args: argparse.Namespace) -> int:
    """Effective cooldown: the one given or, by default, the analysis window."""
    return int(args.cooldown_seconds or args.window_seconds)


def _shutdown_handler(
    signum: int,
    _frame: FrameType | None,
    worker: RollbackWorker,
) -> NoReturn:
    LOGGER.info(
        "Shutting down",
        extra={"signal": signal.Signals(signum).name},
    )
    worker.stop()
    raise GracefulShutdown


def install_signal_handlers(worker: RollbackWorker) -> dict[signal.Signals, signal.Handlers]:
    """Installs SIGINT/SIGTERM handlers and returns the previous ones."""
    previous: dict[signal.Signals, signal.Handlers] = {}

    def handler(signum: int, frame: FrameType | None) -> None:
        _shutdown_handler(signum, frame, worker)

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous[signum] = cast(signal.Handlers, signal.signal(signum, handler))
    return previous


def restore_signal_handlers(previous: dict[signal.Signals, signal.Handlers]) -> None:
    """Restores the previous handlers when the CLI finishes."""
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def build_generate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli generate",
        description=(
            "Generates auth.log, access.log and their labels (labels.jsonl) with "
            "reproducible synthetic scenarios: same seed, same files."
        ),
    )
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--seed", type=int, default=42, help="seed (default: 42)")
    parser.add_argument(
        "--hours",
        type=_positive_float,
        default=6.0,
        help="simulated duration in hours (default: 6)",
    )
    return parser


def generate_main(argv: list[str]) -> int:
    """``generate`` subcommand: writes a labeled synthetic dataset."""
    args = build_generate_parser().parse_args(argv)
    dataset = generate_dataset(seed=args.seed, hours=args.hours)
    paths = write_dataset(dataset, args.out)
    malicious = sum(label.malicious for label in dataset.labels)
    print(
        f"Generated {len(dataset.events)} lines and {len(dataset.labels)} labeled IPs "
        f"({malicious} malicious) in {paths['meta'].parent}"
    )
    return 0


def build_evaluate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli evaluate",
        description=(
            "Replays a labeled dataset through the same pipeline as monitoring, without "
            "firewall or network, and computes precision, recall and false positives per IP."
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--dataset", help="directory written with 'generate'")
    source.add_argument(
        "--seed", type=int, default=42, help="without --dataset, generates one with this seed"
    )
    parser.add_argument("--hours", type=_positive_float, default=6.0)
    parser.add_argument(
        "--llm",
        type=parse_llm_spec,
        action="append",
        help=f"{LLM_HELP}. Repeat it to compare several (default: heuristic, no network)",
    )
    _add_llm_options(parser)
    parser.add_argument("--threshold", type=_positive_integer, default=3)
    parser.add_argument("--window-seconds", type=_positive_integer, default=60)
    parser.add_argument("--cooldown-seconds", type=_positive_integer, default=None)
    _add_long_term_options(parser)
    _add_min_severity_option(parser)
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument(
        "--baseline", help="fails (exit code 1) if any figure is worse than in this JSON"
    )
    parser.add_argument("--write-baseline", help="saves the result as the new baseline")
    return parser


def evaluate_main(argv: list[str]) -> int:
    """``evaluate`` subcommand: measures one or more analyzers and compares with a baseline."""
    args = build_evaluate_parser().parse_args(argv)
    specs: list[LLMSpec] = args.llm or [LLMSpec("heuristic")]
    if len(specs) > 1 and (args.baseline or args.write_baseline):
        raise SystemExit("--baseline and --write-baseline accept a single --llm")
    dataset = (
        load_dataset(args.dataset)
        if args.dataset
        else generate_dataset(seed=args.seed, hours=args.hours)
    )
    settings = ReplaySettings(
        threshold=args.threshold,
        window_seconds=args.window_seconds,
        cooldown_seconds=args.cooldown_seconds,
        long_window_seconds=args.long_window_hours * 3600,
        slow_threshold=args.slow_threshold,
        campaign_min_ips=args.campaign_min_ips,
        min_severity=resolve_min_severity(args.min_severity),
    )
    results = []
    for spec in specs:
        detector = build_detector(spec, _credentials(args))
        try:
            results.append(evaluate(dataset, detector, str(spec), settings))
        finally:
            close_detector(detector)
    summaries = [result.to_dict() for result in results]
    if args.json:
        payload: object = summaries[0] if len(summaries) == 1 else summaries
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(format_report(result) for result in results))
        if len(results) > 1:
            print("\n" + format_comparison(results))
    summary = summaries[0]
    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as handle:
            regressions = compare_with_baseline(summary, json.load(handle))
        if regressions:
            print("\nRegression compared to the baseline:", file=sys.stderr)
            for regression in regressions:
                print(f"  - {regression}", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Dispatches subcommands; without one it keeps the usual monitoring."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == ["generate"]:
        return generate_main(arguments[1:])
    if arguments[:1] == ["evaluate"]:
        return evaluate_main(arguments[1:])
    if arguments[:1] == ["watch"]:
        arguments = arguments[1:]
    return watch_main(arguments)


def watch_main(argv: list[str]) -> int:
    """Monitors a log, analyzes the window and applies the configured response."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.journal_unit and not args.journal:
        parser.error("--journal-unit requires --journal")
    setup_logging(json_format=args.json_logs)
    try:
        whitelist = Whitelist.from_file(
            DEFAULT_WHITELIST if args.whitelist is None else args.whitelist,
            required=args.auto_block or args.whitelist is not None,
            strict=args.auto_block,
        )
    except WhitelistError as error:
        LOGGER.error("Not starting: %s", error)
        return 1
    detector = build_detector(args.llm, _credentials(args))

    database = DatabaseManager(args.db)
    firewall = NetshAdapter() if os.name == "nt" else UfwAdapter()
    geoip = HTTPXGeoIPAdapter() if args.geoip else None

    analyzer = SOCAnalyzer(
        detector,
        HeuristicFallbackAnalyzer(args.threshold),
        LogSanitizer(),
        database,
        firewall,
        geoip,
        whitelist,
        args.ban_time,
        auto_block=args.auto_block,
        dry_run=args.dry_run,
        min_severity=resolve_min_severity(args.min_severity),
    )
    selector = CandidateSelector(
        database,
        args.threshold,
        resolve_cooldown(args),
        whitelist=whitelist,
        login_grace_seconds=LOGIN_GRACE,
    )
    rollback = RollbackWorker(database, firewall)
    tailer = build_tailer(args)
    correlator = build_correlator(args)
    unknown_format = UnknownFormatNotice()
    check_log_is_safe = LogSafetyCheck()
    monitor = WindowMonitor(
        lambda lines: run_analysis_cycle(lines, selector, analyzer, correlator, unknown_format),
        window_seconds=args.window_seconds,
        pending=selector.has_waiting,
    )
    rollback.start()
    previous_handlers = install_signal_handlers(rollback)
    if args.log:
        LOGGER.info("Monitoring log file", extra={"path": args.log})
    exit_code = 0
    try:
        for line in tailer.follow(on_idle=monitor.tick):
            check_log_is_safe(line)
            correlator.observe(line)
            selector.observe(line)
            monitor.add_line(line)
    except (GracefulShutdown, KeyboardInterrupt):
        LOGGER.info("SOC stopped")
    except JournalUnavailableError as error:
        LOGGER.error("Cannot read the systemd journal: %s", error)
        exit_code = 1
    except UnsafeLogError as error:
        LOGGER.error("Stopping, this log cannot be trusted: %s", error)
        exit_code = 1
    finally:
        if waiting := selector.waiting_ips():
            LOGGER.warning(
                "Stopped before analyzing IPs that were waiting for a login: %s",
                ", ".join(waiting),
            )
        rollback.stop()
        restore_signal_handlers(previous_handlers)
        close_detector(detector)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
