"""Every check a change must pass, in one command. CI runs this same file.

Usage: python scripts/check.py [name ...]

Without names it runs them all, even after a failure, and exits with 1 if any failed.
Uses only the standard library.
"""

from __future__ import annotations

import os
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = [sys.executable, "-m"]


def audit_command(version: tuple[int, int]) -> list[str]:
    """pip-audit does not run on 3.10 (see pyproject.toml): there uv runs it on 3.12."""
    if version >= (3, 11):
        return [*MODULE, "pip_audit", "--skip-editable"]
    installed = sysconfig.get_path("purelib")
    uv = ["uv", "run", "--isolated", "--locked", "--extra", "dev", "--python", "3.12"]
    return [*uv, "pip-audit", "--skip-editable", "--path", installed]


CHECKS: dict[str, list[str]] = {
    "lint": [*MODULE, "ruff", "check", "."],
    "format": [*MODULE, "ruff", "format", "--check", "."],
    "types": [*MODULE, "mypy", "src/hawksift"],
    "tests": [*MODULE, "pytest"],
    "benchmark": [
        *MODULE,
        "hawksift.cli",
        "evaluate",
        *("--seed", "42", "--hours", "6", "--baseline", "bench/baseline.json"),
    ],
    "audit": audit_command(sys.version_info[:2]),
}


def passes(name: str) -> bool:
    command = CHECKS[name]
    env = dict(os.environ)
    if name == "benchmark":  # the others read this checkout; it must not measure another one
        env["PYTHONPATH"] = str(ROOT / "src")
    try:
        return subprocess.run(command, cwd=ROOT, env=env, check=False, shell=False).returncode == 0
    except OSError as error:
        print(f"Cannot run {command[0]}: {error}", file=sys.stderr)
        return False


def main(names: list[str]) -> int:
    unknown = [name for name in names if name not in CHECKS]
    if unknown:
        print(f"Unknown check: {', '.join(unknown)} (use: {', '.join(CHECKS)})", file=sys.stderr)
        return 2
    results = {}
    for name in names or CHECKS:
        print(f"\n==> {name}", flush=True)
        results[name] = passes(name)
    print("\n===== Checks =====")
    for name, ok in results.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
