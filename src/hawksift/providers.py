"""Choice of analyzer from ``--llm provider[:model]``.

``heuristic`` uses no LLM. Every other provider, Groq included, uses the
OpenAI-API-compatible adapter; Groq has a default model, the rest need one.
"""

from __future__ import annotations

import argparse
import logging
import os
from dataclasses import dataclass

from hawksift.adapters.openai_compat import PROVIDERS, OpenAICompatibleDetector, is_loopback_url
from hawksift.domain.ports import ThreatDetector

LOGGER = logging.getLogger(__name__)

PROVIDER_NAMES = ("heuristic", *PROVIDERS)


@dataclass(frozen=True)
class LLMSpec:
    provider: str
    model: str | None = None

    def __str__(self) -> str:
        return f"{self.provider}:{self.model}" if self.model else self.provider


def parse_llm_spec(value: str) -> LLMSpec:
    """Parses ``provider[:model]``; the model may contain ``:`` (``qwen3.5:9b``)."""
    provider, _, model = value.partition(":")
    if provider not in PROVIDER_NAMES:
        raise argparse.ArgumentTypeError(
            f"unknown provider '{provider}' (use: {', '.join(PROVIDER_NAMES)})"
        )
    if provider == "heuristic" and model:
        raise argparse.ArgumentTypeError("heuristic does not take a model")
    if provider in PROVIDERS and not model and PROVIDERS[provider].default_model is None:
        raise argparse.ArgumentTypeError(f"give the model: {provider}:<model>")
    return LLMSpec(provider, model or None)


@dataclass(frozen=True)
class Credentials:
    groq_key: str | None = None
    llm_key: str | None = None
    llm_url: str | None = None
    timeout: float = 60.0


def build_detector(spec: LLMSpec, credentials: Credentials) -> ThreatDetector | None:
    """Builds the detector, or exits with a clear message if configuration is missing."""
    if spec.provider == "heuristic":
        return None
    provider = PROVIDERS[spec.provider]
    base_url = credentials.llm_url or provider.base_url
    if base_url is None:
        raise SystemExit(f"--llm {spec.provider} needs --llm-url")
    if spec.provider == "groq":
        api_key = credentials.groq_key or credentials.llm_key
        if not api_key:
            raise SystemExit("GROQ_API_KEY is missing. Set the environment variable.")
    else:
        api_key = credentials.llm_key or (os.getenv(provider.key_env) if provider.key_env else None)
    if spec.provider == "openrouter" and not api_key:
        raise SystemExit("OPENROUTER_API_KEY (or --llm-key) is missing.")
    if not is_loopback_url(base_url):
        LOGGER.warning(
            "The LLM is not on this machine: the sanitized evidence will be sent to it",
            extra={"llm_url": base_url, "provider": spec.provider},
        )
    # parse_llm_spec requires a model when the provider has no default one.
    model = spec.model or provider.default_model or ""
    return OpenAICompatibleDetector(base_url, model, api_key=api_key, timeout=credentials.timeout)


def close_detector(detector: ThreatDetector | None) -> None:
    """Releases the detector's HTTP connection, if it has one."""
    close = getattr(detector, "close", None)
    if callable(close):
        close()
