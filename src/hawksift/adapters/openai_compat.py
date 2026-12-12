"""Detector for any server compatible with the OpenAI chat API.

Ollama, LM Studio, vLLM, llama.cpp, OpenRouter and Groq expose ``/v1/chat/completions``
with a JSON schema ``response_format``. A single adapter, written with ``httpx``, serves
them all: each provider is just a URL and, if it needs one, a key.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from hawksift.adapters.llm import SYSTEM_PROMPT
from hawksift.domain.models import SeverityEnum, ThreatReport

LOGGER = logging.getLogger(__name__)

# Small models follow the schema better if we also describe it to them.
SCHEMA_HINT = """Answer only with JSON of this shape:
{"threats": [{"ip": "<IP from the evidence>", "type": "<attack type>",
"severity": "Low|Medium|High|Critical"}]}
Include only IPs with malicious activity; if there are none, return
{"threats": []}."""

THREAT_REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "threats": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "type": {"type": "string"},
                    "severity": {"type": "string", "enum": [s.value for s in SeverityEnum]},
                },
                "required": ["ip", "type", "severity"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["threats"],
    "additionalProperties": False,
}

_CODE_FENCE = re.compile(r"^```(?:json)?\s*(?P<body>.*?)\s*```$", re.DOTALL)
_TRANSIENT_STATUS = {408, 429, 500, 502, 503, 504}


@dataclass(frozen=True)
class Provider:
    """Default URL of a provider and the environment variable of its key."""

    base_url: str | None
    key_env: str | None
    default_model: str | None = None


PROVIDERS: dict[str, Provider] = {
    "groq": Provider("https://api.groq.com/openai/v1", "GROQ_API_KEY", "openai/gpt-oss-20b"),
    "ollama": Provider("http://localhost:11434/v1", None),
    "lmstudio": Provider("http://localhost:1234/v1", None),
    "openrouter": Provider("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "custom": Provider(None, "LLM_API_KEY"),
}


def is_loopback_url(url: str) -> bool:
    """Tells whether the URL points to this same machine (logs do not leave it)."""
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_transient(error: BaseException) -> bool:
    if isinstance(error, (httpx.TransportError, TimeoutError)):
        return True
    if isinstance(error, httpx.HTTPStatusError):
        return error.response.status_code in _TRANSIENT_STATUS
    return False


class OpenAICompatibleDetector:
    """Classifies evidence with an OpenAI-compatible server and validates the response."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if not model:
            raise ValueError("model is required")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.model = model
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = client or httpx.Client(timeout=timeout)
        self._headers = headers

    def _payload(self, evidence: str) -> dict[str, Any]:
        return {
            "model": self.model,
            "temperature": 0,
            "stream": False,
            "messages": [
                {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{SCHEMA_HINT}"},
                {"role": "user", "content": evidence},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "ThreatReport", "schema": THREAT_REPORT_SCHEMA},
            },
        }

    @retry(
        retry=retry_if_exception(_is_transient),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def analyze(self, evidence: str) -> ThreatReport:
        """Sends the sanitized evidence and returns a validated ``ThreatReport``."""
        response = self._client.post(
            f"{self.base_url}/chat/completions",
            json=self._payload(evidence),
            headers=self._headers,
        )
        response.raise_for_status()
        try:
            content = response.json()["choices"][0]["message"]["content"]
            text = str(content).strip()
            fenced = _CODE_FENCE.match(text)
            return ThreatReport.model_validate_json(fenced["body"] if fenced else text)
        except (KeyError, IndexError, TypeError, ValueError, ValidationError) as error:
            LOGGER.error("The LLM returned an invalid structure", extra={"model": self.model})
            raise RuntimeError("Invalid structured response from the LLM") from error

    def close(self) -> None:
        self._client.close()
