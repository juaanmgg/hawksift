"""Repository hygiene: ignored local artifacts, the real CI badge and pinned actions."""

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CI_BADGE = (
    "[![CI](https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml/badge.svg)]"
    "(https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml)"
)


@pytest.mark.parametrize(
    "path",
    [
        "threat_intel.db",
        "threat_intel.db-wal",
        "threat_intel.db-shm",
        "data/threat_intel.db",
        "whitelist.txt",
        ".env",
        "venv/bin/python",
        ".venv/bin/python",
    ],
)
def test_local_artifacts_are_git_ignored(path: str) -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", path],
        cwd=ROOT,
        check=False,
        shell=False,
    )
    assert result.returncode == 0, f"{path} is not ignored by .gitignore"


def test_example_whitelist_is_not_ignored() -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", "whitelist.example.txt"],
        cwd=ROOT,
        check=False,
        shell=False,
    )
    assert result.returncode == 1


def test_readme_uses_real_ci_badge() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert CI_BADGE in readme
    assert "badge/build-passing" not in readme


def test_no_tracked_file_matches_gitignore() -> None:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--ignored", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        shell=False,
        capture_output=True,
        text=True,
    )
    assert result.stdout.splitlines() == []


def test_workflow_actions_are_pinned_to_a_commit() -> None:
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    uses = [
        (path.name, line.strip().removeprefix("- "))
        for path in workflows
        for line in path.read_text(encoding="utf-8").splitlines()
        if re.match(r"\s*(- )?uses:", line)
    ]
    # A tag can be moved to other code; a commit cannot. Workflows of this repo start with "./".
    pinned = re.compile(r"uses: (\./\S+|[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+)")

    assert uses
    assert [item for item in uses if not pinned.fullmatch(item[1])] == []


@pytest.mark.parametrize("ecosystem", ["github-actions", "uv", "docker"])
def test_dependabot_keeps_what_is_pinned_up_to_date(ecosystem: str) -> None:
    config = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    entries = config.split("  - package-ecosystem: ")[1:]
    entry = next(entry for entry in entries if entry.splitlines()[0] == ecosystem)

    assert "interval: weekly" in entry
    assert "groups:" in entry
