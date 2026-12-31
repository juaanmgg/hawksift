import json
import logging
import sys

import pytest

from hawksift.common.logging import JSONFormatter, TextFormatter, setup_logging


def test_json_formatter_includes_standard_and_extra_fields() -> None:
    record = logging.LogRecord("test", logging.INFO, __file__, 1, "hello %s", ("world",), None)
    record.request_id = "abc"

    payload = json.loads(JSONFormatter().format(record))

    assert payload["logger"] == "test"
    assert payload["message"] == "hello world"
    assert payload["level"] == "INFO"
    assert payload["request_id"] == "abc"
    assert "timestamp" in payload


def test_setup_logging_supports_standard_and_json_formats() -> None:
    setup_logging("WARNING", json_format=False)
    root = logging.getLogger()
    assert root.level == logging.WARNING
    assert isinstance(root.handlers[0].formatter, logging.Formatter)

    setup_logging("INFO", json_format=True)
    assert isinstance(root.handlers[0].formatter, JSONFormatter)


def test_setup_logging_rejects_unknown_level() -> None:
    with pytest.raises(ValueError, match="Invalid"):
        setup_logging("NOT_A_LEVEL")


def test_json_formatter_includes_traceback() -> None:
    try:
        raise RuntimeError("database is locked")
    except RuntimeError:
        record = logging.LogRecord("test", logging.ERROR, __file__, 1, "fallo", (), sys.exc_info())

    payload = json.loads(JSONFormatter().format(record))

    assert payload["message"] == "fallo"
    assert "RuntimeError: database is locked" in payload["exception"]


def _text(message: str, **extra: object) -> str:
    record = logging.LogRecord("test", logging.INFO, __file__, 1, message, (), None)
    record.__dict__.update(extra)
    return TextFormatter("%(levelname)s %(message)s").format(record)


def test_text_formatter_shows_which_ip_and_why() -> None:
    line = _text("Simulated action", ip="203.0.113.5", type="SSH Brute Force", severity="High")

    assert line == 'INFO Simulated action: ip=203.0.113.5 type="SSH Brute Force" severity=High'


def test_text_formatter_leaves_out_other_fields() -> None:
    """The error of an LLM provider, for example, may contain the key."""
    assert _text("LLM unreachable", error="401 for key sk-secret") == "INFO LLM unreachable"


def test_text_formatter_keeps_hostile_values_in_one_short_line() -> None:
    line = _text("IP blocked", type='x"\n2026 INFO fake: ip=1.1.1.1\x1b[2J\u202e' + "a" * 5000)

    assert line.isascii() and line.isprintable()
    assert r"\"\n2026" in line
    assert len(line) < 500


def test_setup_logging_uses_the_text_formatter_by_default() -> None:
    setup_logging()

    assert isinstance(logging.getLogger().handlers[0].formatter, TextFormatter)
