"""``scripts/check.py`` cannot say that all is well when a check failed or did not run."""

import importlib.util
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def check() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check", ROOT / "scripts" / "check.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_run(monkeypatch: pytest.MonkeyPatch, check: ModuleType, failing: str) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, int(command == check.CHECKS.get(failing)))

    monkeypatch.setattr(check.subprocess, "run", run)
    return calls


def test_all_checks_run_and_pass(check: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_run(monkeypatch, check, failing="")

    assert check.main([]) == 0
    assert calls == list(check.CHECKS.values())


@pytest.mark.parametrize("name", ["lint", "format", "types", "tests", "benchmark", "audit"])
def test_one_failure_fails_the_command_and_the_rest_still_run(
    check: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    calls = fake_run(monkeypatch, check, failing=name)

    assert check.main([]) == 1
    assert len(calls) == len(check.CHECKS)
    assert f"FAIL  {name}" in capsys.readouterr().out


def test_a_missing_tool_is_a_failure(check: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(check.CHECKS, "lint", ["hawksift-no-such-tool"])

    assert check.main(["lint"]) == 1


def test_the_code_checked_is_the_one_in_this_checkout(
    check: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = f"import hawksift; assert hawksift.__path__[0].startswith({str(ROOT)!r})"
    monkeypatch.setitem(check.CHECKS, "benchmark", [check.sys.executable, "-c", code])

    assert check.ENV["PYTHONPATH"] == str(ROOT / "src")
    assert check.main(["benchmark"]) == 0


def test_an_unknown_name_runs_nothing(check: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_run(monkeypatch, check, failing="")

    assert check.main(["lint", "typo"]) == 2
    assert calls == []


@pytest.mark.parametrize(("version", "tool"), [((3, 10), "uv"), ((3, 12), "pip_audit")])
def test_the_audit_runs_on_every_supported_python(
    check: ModuleType, version: tuple[int, int], tool: str
) -> None:
    assert tool in check.audit_command(version)


def test_ci_runs_the_same_command() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "run: python scripts/check.py\n" in workflow
