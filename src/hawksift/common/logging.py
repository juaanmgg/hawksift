"""Standard and JSON logging configuration."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any


class JSONFormatter(logging.Formatter):
    """Serializes records with standard fields and extra values."""

    _reserved = frozenset(logging.LogRecord("", 0, "", 0, "", (), None).__dict__)

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
        }
        payload.update(
            {
                key: value
                for key, value in record.__dict__.items()
                if key not in self._reserved and not key.startswith("_")
            }
        )
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class TextFormatter(logging.Formatter):
    """Plain text that also says which IP a message is about, and why."""

    # Only these: other extra values may hold what must not be logged, like a provider's error.
    _shown = ("ip", "type", "severity", "min_severity", "country", "reason")
    _max_length = 300

    def formatMessage(self, record: logging.LogRecord) -> str:
        fields = [
            f"{name}={self._safe(record.__dict__[name])}"
            for name in self._shown
            if name in record.__dict__
        ]
        text = super().formatMessage(record)
        return f"{text}: {' '.join(fields)}" if fields else text

    def _safe(self, value: object) -> str:
        """The value may come from an LLM or a third party: it cannot forge or split a line."""
        text = str(value)[: self._max_length]
        return text if re.fullmatch(r"[A-Za-z0-9.:/_-]+", text) else json.dumps(text)


def setup_logging(level: str = "INFO", json_format: bool = False) -> None:
    """Configures the root logger idempotently."""
    numeric_level = getattr(logging, level.upper(), None)
    if not isinstance(numeric_level, int):
        raise ValueError(f"Invalid logging level: {level}")

    root = logging.getLogger()
    root.setLevel(numeric_level)
    handler = logging.StreamHandler()
    handler.setFormatter(
        JSONFormatter()
        if json_format
        else TextFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    for existing in root.handlers[:]:
        root.removeHandler(existing)
        existing.close()
    root.addHandler(handler)
