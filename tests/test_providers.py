"""LLM providers: OpenAI-compatible adapter, --llm and comparison in evaluate."""

import argparse
import json
import logging
from unittest.mock import MagicMock, patch

import httpx
import pytest

from hawksift import cli
from hawksift.adapters.openai_compat import (
    THREAT_REPORT_SCHEMA,
    OpenAICompatibleDetector,
    is_loopback_url,
)
from hawksift.bench.evaluation import format_comparison, score
from hawksift.bench.generator import Label
from hawksift.domain.models import SeverityEnum, ThreatReport
from hawksift.providers import (
    Credentials,
    LLMSpec,
    build_detector,
    close_detector,
    parse_llm_spec,
)

REPORT = {"threats": [{"ip": "203.0.113.9", "type": "SSH Brute Force", "severity": "High"}]}


def _completion(content: str) -> dict[str, object]:
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def _detector(handler, api_key: str | None = None) -> OpenAICompatibleDetector:
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return OpenAICompatibleDetector("http://localhost:11434/v1/", "m:7b", api_key, client=client)


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(OpenAICompatibleDetector.analyze.retry, "sleep", lambda _: None)


def test_detector_sends_schema_and_parses_the_report() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_completion(json.dumps(REPORT)))

    report = _detector(handler).analyze("<untrusted_evidence>x</untrusted_evidence>")

    assert report.threats[0].severity is SeverityEnum.HIGH
    request = requests[0]
    assert str(request.url) == "http://localhost:11434/v1/chat/completions"
    assert "authorization" not in request.headers
    body = json.loads(request.content)
    assert body["model"] == "m:7b"
    assert body["temperature"] == 0
    assert body["response_format"]["json_schema"]["schema"] == THREAT_REPORT_SCHEMA
    assert body["messages"][1]["content"] == "<untrusted_evidence>x</untrusted_evidence>"
    assert "untrusted_evidence" in body["messages"][0]["content"]


def test_detector_sends_bearer_key_and_accepts_code_fences() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["authorization"])
        return httpx.Response(200, json=_completion(f"```json\n{json.dumps(REPORT)}\n```"))

    report = _detector(handler, api_key="secreta").analyze("e")

    assert seen == ["Bearer secreta"]
    assert len(report.threats) == 1


@pytest.mark.parametrize(
    "payload",
    [_completion("not json"), _completion('{"threats": [{"ip": "x"}]}'), {"choices": []}],
)
def test_detector_rejects_invalid_answers(payload: dict[str, object]) -> None:
    detector = _detector(lambda _: httpx.Response(200, json=payload))

    with pytest.raises(RuntimeError, match="Invalid"):
        detector.analyze("e")


def test_detector_retries_transient_errors_only() -> None:
    answers = iter([httpx.Response(503), httpx.Response(200, json=_completion('{"threats":[]}'))])
    calls: list[int] = []

    def handler(_: httpx.Request) -> httpx.Response:
        calls.append(1)
        return next(answers)

    assert _detector(handler).analyze("e") == ThreatReport(threats=[])
    assert len(calls) == 2

    calls.clear()

    def bad_request(_: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(400)

    with pytest.raises(httpx.HTTPStatusError):
        _detector(bad_request).analyze("e")
    assert len(calls) == 1


def test_detector_retries_connection_errors_and_gives_up() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ConnectError("no server", request=request)

    with pytest.raises(httpx.ConnectError):
        _detector(handler).analyze("e")
    assert len(calls) == 3


@pytest.mark.parametrize(
    ("url", "model", "timeout"),
    [("ftp://x", "m", 1.0), ("http://x", "", 1.0), ("http://x", "m", 0.0)],
)
def test_detector_validates_configuration(url: str, model: str, timeout: float) -> None:
    with pytest.raises(ValueError):
        OpenAICompatibleDetector(url, model, timeout=timeout)


def test_detector_close_releases_the_client() -> None:
    client = MagicMock()
    OpenAICompatibleDetector("http://localhost/v1", "m", client=client).close()

    client.close.assert_called_once_with()


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://localhost:11434/v1", True),
        ("http://127.0.0.1:1234/v1", True),
        ("http://[::1]:8000/v1", True),
        ("http://192.168.1.20:11434/v1", False),
        ("https://openrouter.ai/api/v1", False),
    ],
)
def test_loopback_detection(url: str, expected: bool) -> None:
    assert is_loopback_url(url) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("heuristic", LLMSpec("heuristic")),
        ("groq", LLMSpec("groq")),
        ("groq:openai/gpt-oss-120b", LLMSpec("groq", "openai/gpt-oss-120b")),
        ("ollama:qwen3.5:9b", LLMSpec("ollama", "qwen3.5:9b")),
    ],
)
def test_parse_llm_spec(value: str, expected: LLMSpec) -> None:
    assert parse_llm_spec(value) == expected
    assert str(expected) == value


@pytest.mark.parametrize("value", ["gpt", "heuristic:x", "ollama", "custom:"])
def test_parse_llm_spec_rejects_invalid_values(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        parse_llm_spec(value)


def test_build_detector_heuristic_and_groq(caplog: pytest.LogCaptureFixture) -> None:
    assert build_detector(LLMSpec("heuristic"), Credentials()) is None
    with pytest.raises(SystemExit, match="GROQ_API_KEY"):
        build_detector(LLMSpec("groq"), Credentials())

    with caplog.at_level(logging.WARNING):
        default = build_detector(LLMSpec("groq"), Credentials(groq_key="k"))
    other = build_detector(LLMSpec("groq", "openai/gpt-oss-120b"), Credentials(groq_key="k"))

    assert isinstance(default, OpenAICompatibleDetector)
    assert isinstance(other, OpenAICompatibleDetector)
    assert default.base_url == "https://api.groq.com/openai/v1"
    assert default.model == "openai/gpt-oss-20b"
    assert other.model == "openai/gpt-oss-120b"
    assert "not on this machine" in caplog.text
    assert "k" not in caplog.text.split()
    default.close()
    other.close()


def test_build_detector_local_ollama_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        detector = build_detector(LLMSpec("ollama", "qwen3.5:9b"), Credentials(timeout=5))

    assert isinstance(detector, OpenAICompatibleDetector)
    assert detector.base_url == "http://localhost:11434/v1"
    assert caplog.records == []
    detector.close()


def test_build_detector_remote_url_warns(caplog: pytest.LogCaptureFixture) -> None:
    credentials = Credentials(llm_url="http://192.168.1.20:11434/v1")
    with caplog.at_level(logging.WARNING):
        detector = build_detector(LLMSpec("ollama", "m"), credentials)

    assert isinstance(detector, OpenAICompatibleDetector)
    assert detector.base_url == "http://192.168.1.20:11434/v1"
    assert "will be sent to it" in caplog.text
    detector.close()


def test_build_detector_custom_and_openrouter_need_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="--llm-url"):
        build_detector(LLMSpec("custom", "m"), Credentials())
    with pytest.raises(SystemExit, match="OPENROUTER_API_KEY"):
        build_detector(LLMSpec("openrouter", "m"), Credentials())

    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")
    with patch("hawksift.providers.OpenAICompatibleDetector") as compatible:
        build_detector(LLMSpec("openrouter", "vendor/model"), Credentials())

    assert compatible.call_args.args == ("https://openrouter.ai/api/v1", "vendor/model")
    assert compatible.call_args.kwargs["api_key"] == "or-key"


def test_close_detector_tolerates_detectors_without_close() -> None:
    close_detector(None)
    close_detector(object())
    detector = MagicMock()
    close_detector(detector)

    detector.close.assert_called_once_with()


def test_watch_with_heuristic_needs_no_groq_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.cli.SOCAnalyzer") as analyzer_class,
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        assert cli.main(["--log", "auth.log", "--llm", "heuristic"]) == 0

    assert analyzer_class.call_args.args[0] is None


def test_watch_default_is_the_heuristic_engine() -> None:
    """Without --llm nothing leaves the machine and no key is needed."""
    assert cli.build_parser().parse_args(["--log", "a"]).llm == LLMSpec("heuristic")


def test_watch_without_llm_or_key_starts_with_the_heuristic_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector") as groq_class,
        patch("hawksift.cli.SOCAnalyzer") as analyzer_class,
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        assert cli.main(["--log", "auth.log"]) == 0

    groq_class.assert_not_called()
    assert analyzer_class.call_args.args[0] is None


def test_evaluate_compares_several_analyzers(capsys: pytest.CaptureFixture[str]) -> None:
    fake = MagicMock()
    fake.analyze.return_value = ThreatReport(threats=[])
    with patch("hawksift.providers.OpenAICompatibleDetector", return_value=fake):
        code = cli.main(["evaluate", "--hours", "1", "--llm", "heuristic", "--llm", "ollama:m"])

    output = capsys.readouterr().out
    assert code == 0
    assert "Comparison" in output
    assert '"ollama:m"' in output
    fake.close.assert_called_once_with()


def test_evaluate_json_lists_every_analyzer(capsys: pytest.CaptureFixture[str]) -> None:
    fake = MagicMock()
    fake.analyze.return_value = ThreatReport(threats=[])
    with patch("hawksift.providers.OpenAICompatibleDetector", return_value=fake):
        cli.main(["evaluate", "--hours", "1", "--json", "--llm", "heuristic", "--llm", "ollama:m"])

    summaries = json.loads(capsys.readouterr().out)
    assert [item["detector"] for item in summaries] == ["heuristic", "ollama:m"]


def test_evaluate_baseline_needs_a_single_analyzer() -> None:
    with pytest.raises(SystemExit, match="a single --llm"):
        cli.main(["evaluate", "--llm", "heuristic", "--llm", "groq", "--baseline", "b.json"])


def test_format_comparison() -> None:
    labels = [Label("192.0.2.1", "ataque", True, "SSH")]

    table = format_comparison([score(labels, {"192.0.2.1"}, "a"), score(labels, set(), "b")])

    assert "Comparison" in table
    assert "100.0%" in table and "0.0%" in table
