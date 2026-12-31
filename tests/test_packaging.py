"""Packaging: the Docker image installs the package and starts the modular CLI."""

import json
import logging
import re
import sys
from pathlib import Path

import pytest

from hawksift.services.whitelist import Whitelist

ROOT = Path(__file__).resolve().parents[1]


def _dockerfile_instructions() -> list[str]:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def test_dockerfile_installs_package_and_uses_module_entrypoint() -> None:
    instructions = _dockerfile_instructions()

    assert any("uv sync --locked --no-dev --no-editable" in line for line in instructions)
    assert not any("pip install" in line for line in instructions)
    entrypoints = [line for line in instructions if line.startswith("ENTRYPOINT")]
    assert len(entrypoints) == 1
    assert json.loads(entrypoints[0].removeprefix("ENTRYPOINT")) == ["python", "-m", "hawksift.cli"]


def test_dockerfile_copies_sources_before_installing() -> None:
    instructions = _dockerfile_instructions()
    install = next(i for i, line in enumerate(instructions) if "uv sync" in line)
    copies = [i for i, line in enumerate(instructions) if re.match(r"COPY\s+(src|\.)\s", line)]

    assert copies and min(copies) < install
    assert "COPY pyproject.toml uv.lock ./" in instructions[:install]


def test_docker_images_are_pinned_by_digest() -> None:
    images = [line for line in _dockerfile_instructions() if line.startswith("FROM ")]

    assert images
    for image in images:
        assert re.fullmatch(r"FROM \S+:\S+@sha256:[0-9a-f]{64}( AS \w+)?", image), image
    assert images[-1].startswith("FROM python:3.12-slim@")


def test_ci_and_release_install_the_locked_versions() -> None:
    workflows = ROOT / ".github" / "workflows"
    locked = (ROOT / "uv.lock").read_text(encoding="utf-8")

    assert not (ROOT / "requirements.txt").exists(), "uv.lock is the only list of versions"
    for package in _declared_dependencies() | {"ruff", "mypy", "pytest", "pip-audit", "twine"}:
        assert f'name = "{package}"' in locked, package
    for name in ("ci.yml", "release.yml"):
        workflow = (workflows / name).read_text(encoding="utf-8")
        installs = re.findall(r"^.*\bpip install .*$", workflow, re.MULTILINE)
        assert "uv sync --locked" in workflow, name
        # The only pip install is the wheel's smoke test: what a user gets from PyPI.
        assert all("/tmp/wheel-env/bin/pip install dist/*.whl" in line for line in installs), name


def test_whitelist_example_loads_without_warnings(caplog: pytest.LogCaptureFixture) -> None:
    path = ROOT / "whitelist.example.txt"
    assert path.is_file()

    with caplog.at_level(logging.WARNING):
        whitelist = Whitelist.from_file(path)

    assert caplog.records == []
    assert "192.168.1.1" in whitelist


def test_legacy_facade_is_removed() -> None:
    import importlib.util

    assert not (ROOT / "soc_agent.py").exists()
    assert importlib.util.find_spec("hawksift.compat") is None


def test_old_package_name_is_gone_and_rename_is_documented() -> None:
    import importlib.util

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert importlib.util.find_spec("ai_soc") is None
    assert 'name = "hawksift"' in pyproject
    assert 'hawksift = "hawksift.cli:main"' in pyproject
    breaking = _changelog_section("⚠️ Breaking changes", "0.4.0")
    assert "python -m ai_soc.cli" in breaking
    assert "hawksift" in breaking


def _declared_dependencies() -> set[str]:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    block = pyproject.split("dependencies = [", 1)[1].split("]", 1)[0]
    names = {re.split(r"[<>=!~ ]", item.strip().strip('",'))[0] for item in block.splitlines()}
    return {name for name in names if name}


def test_unused_legacy_dependencies_are_dropped() -> None:
    dependencies = _declared_dependencies()

    assert "requests" not in dependencies
    assert "langchain-core" not in dependencies
    # Groq goes through the OpenAI-compatible adapter: langchain pulled in langsmith and
    # orjson, whose advisories blocked pip-audit.
    assert "langchain-groq" not in dependencies


def test_version_is_0_4_0_and_has_its_changelog_section() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert re.search(r'^version = "0\.4\.0"$', pyproject, re.MULTILINE)
    assert "## [0.4.0]" in changelog
    # release.yml takes the notes from the version's section: Unreleased has to be empty.
    unreleased = changelog.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
    assert unreleased.strip() == ""


def test_changelog_keeps_the_0_2_0_breaking_change() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert "## [0.2.0]" in changelog
    assert "soc_agent.py" in changelog
    assert "python -m hawksift.cli" in changelog


def test_readme_docker_example_mounts_a_data_directory() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert '-v "$(pwd)/data:/app/data"' in readme
    assert "--db /app/data/threat_intel.db" in readme
    assert "touch threat_intel.db" not in readme


def _changelog_section(title: str, version: str) -> str:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    release = changelog.split(f"## [{version}]", 1)[1].split("\n## [", 1)[0]
    return release.split(f"### {title}", 1)[1].split("\n### ", 1)[0]


def test_changelog_lists_min_severity_default_and_db_migration_as_breaking() -> None:
    breaking = _changelog_section("⚠️ Breaking changes", "0.2.0")

    assert "--min-severity" in breaking
    assert "Baja" in breaking
    assert "--db" in breaking
    assert "data/" in breaking


def test_coverage_gate_is_90_percent() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert "--cov-fail-under=90" in pyproject


def test_ci_has_docker_smoke_job() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    docker_job = workflow.split("\n  docker:\n", 1)[1]

    assert "runs-on: ubuntu-latest" in docker_job
    assert "docker build" in docker_job
    assert "docker run --rm" in docker_job and "--help" in docker_job
    assert "-- --db" in docker_job
    assert "-- --min-severity" in docker_job


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="bash script for Mac/Linux; on Windows `bash` is usually the WSL launcher",
)
def test_e2e_vm_script_is_valid_bash() -> None:
    import os
    import shutil
    import subprocess

    script = ROOT / "scripts" / "e2e_vm.sh"
    assert os.access(script, os.X_OK)
    bash = shutil.which("bash")
    assert bash is not None
    subprocess.run([bash, "-n", str(script)], check=True, shell=False)


def test_e2e_wsl_script_runs_the_same_cases_and_is_documented() -> None:
    script = (ROOT / "scripts" / "e2e_wsl.ps1").read_text(encoding="utf-8")
    assert "scripts/e2e_guest.py" in script
    assert "hawksift-e2e" in script
    assert "scripts/e2e_wsl.ps1" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_e2e_vm_script_is_documented() -> None:
    assert (ROOT / "scripts" / "e2e_vm.sh").is_file()
    assert (ROOT / "scripts" / "e2e_guest.py").is_file()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## E2E test in a VM" in readme
    assert "scripts/e2e_vm.sh" in readme


def test_pyproject_has_the_metadata_pypi_shows() -> None:
    # tomllib only exists from Python 3.11 and CI also runs 3.10.
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert re.search(r'^readme = "README.md"$', pyproject, re.MULTILINE)
    assert re.search(r'^license = "MIT"$', pyproject, re.MULTILINE)
    assert re.search(r'^description = ".+"$', pyproject, re.MULTILINE)
    for url in ("Homepage", "Changelog", "Issues"):
        assert re.search(rf"^{url} = ", pyproject, re.MULTILINE), url
    assert '"Programming Language :: Python :: 3.10"' in pyproject


def test_release_workflow_uses_trusted_publishing_and_checks_the_tag() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "tags:" in workflow and '"v*"' in workflow
    assert "id-token: write" in workflow
    assert "pypa/gh-action-pypi-publish" in workflow
    assert "secrets.PYPI" not in workflow, "Trusted Publishing needs no PyPI token"
    assert "ghcr.io" in workflow
    assert "does not match" in workflow, "the tag must be checked against pyproject"


def test_release_runs_the_whole_ci_on_a_commit_of_main_before_publishing() -> None:
    workflows = ROOT / ".github" / "workflows"
    release = (workflows / "release.yml").read_text(encoding="utf-8")
    jobs = dict(re.findall(r"^  ([\w-]+):\n((?:(?:    .*)?\n)+)", release, re.MULTILINE))

    assert "  workflow_call:" in (workflows / "ci.yml").read_text(encoding="utf-8")
    assert "uses: ./.github/workflows/ci.yml" in jobs["ci"]
    assert "needs: ci" in jobs["build"]
    assert "merge-base --is-ancestor" in jobs["build"]
    assert "needs: build" in jobs["pypi"]
    assert "needs: build" in jobs["docker"]
