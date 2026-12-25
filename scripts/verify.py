"""Uses HawkSift like a user would, with a fake ``ufw``, and keeps the evidence.

Usage: python scripts/verify.py [--out DIRECTORY]

It installs the package from this repository in a new virtual environment and runs the real
``hawksift`` command on a log that grows. The real firewall is never touched: the PATH has
nothing but a fake ``ufw``. Linux and macOS only. Uses only the standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import venv
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 75.0  # the rollback looks for expired blocks every 60 s

ATTACKER = "203.0.113.50"
PROTECTED = "198.51.100.7"
INJECTED = "192.0.2.1"
INJECTOR = "203.0.113.60"
LAST = "203.0.113.70"

# Records each call. It fails while a file called "broken" is next to the record.
FAKE_UFW = """#!/bin/sh
echo "$*" >> "$HAWKSIFT_UFW_CALLS"
[ ! -e "${HAWKSIFT_UFW_CALLS%/*}/broken" ]
"""


class Run:
    """One directory of evidence and the commands that write to it."""

    def __init__(self, out: Path, work: Path, results: dict[str, bool]) -> None:
        self.out = out
        self.bin = work / "bin"
        self.python = work / "venv" / "bin" / "python"
        self.hawksift = work / "venv" / "bin" / "hawksift"
        self.calls = out / "ufw-calls.txt"
        self.db = out / "threats.db"
        self.log = out / "auth.log"
        self.whitelist = out / "whitelist.txt"
        self.output = out / "hawksift.log"
        self.results = results
        out.mkdir(exist_ok=True)
        for path in (self.calls, self.log, self.output):
            path.touch()
        self.whitelist.write_text("198.51.100.0/24\n", encoding="utf-8")
        self.env = {
            "PATH": str(self.bin),  # nothing else, so the real ufw cannot be found
            "HAWKSIFT_UFW_CALLS": str(self.calls),
            "HOME": str(work),
        }

    def record(self, name: str, ok: bool) -> None:
        self.results[name] = ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)

    def install(self) -> None:
        self.bin.mkdir(parents=True)
        ufw = self.bin / "ufw"
        ufw.write_text(FAKE_UFW, encoding="utf-8")
        ufw.chmod(0o755)
        venv.create(self.python.parents[1], with_pip=True)
        pip = [str(self.python), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
        # From a copy: building in the repository would reuse old files left in ``build``.
        copy = self.bin.with_name("source")
        shutil.copytree(ROOT / "src", copy / "src", ignore=shutil.ignore_patterns("*.egg-info"))
        for name in ("pyproject.toml", "README.md", "LICENSE"):
            shutil.copy(ROOT / name, copy)
        subprocess.run([*pip, str(copy)], check=True, shell=False)

    def command(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.hawksift), *arguments],
            env=self.env,
            cwd=self.out,
            check=False,
            shell=False,
            capture_output=True,
            text=True,
        )

    def start(self, mode: str) -> subprocess.Popen[bytes]:
        """Starts monitoring and waits until it has opened the log."""
        seen = self.printed().count("Monitoring log file")
        with self.output.open("ab") as output:
            process = subprocess.Popen(
                [
                    *(str(self.hawksift), "--log", str(self.log), "--db", str(self.db)),
                    *("--whitelist", str(self.whitelist), mode),
                ],
                env=self.env,
                cwd=self.out,
                stdout=output,
                stderr=subprocess.STDOUT,
                shell=False,
            )
        started = wait_until(lambda: self.printed().count("Monitoring log file") > seen)
        if not started or process.poll() is not None:
            process.kill()
            raise SystemExit(f"HawkSift did not start: see {self.output}")
        time.sleep(1)  # the message comes just before it opens the log and goes to its end
        return process

    def printed(self) -> str:
        return self.output.read_text(encoding="utf-8", errors="replace")

    def attack(self, ip: str, user: str = "root") -> None:
        """Eight wrong passwords, one per connection."""
        now = f"{datetime.now():%b %d %H:%M:%S}"
        with self.log.open("a", encoding="utf-8") as log:
            for port in range(40000, 40008):
                message = f"Failed password for {user} from {ip} port {port} ssh2"
                log.write(f"{now} server sshd[{port}]: {message}\n")

    def ufw(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def rule_calls(self, action: str, ip: str) -> int:
        return self.ufw().count(f"{action} deny from {ip} to any")

    def rows(self, ip: str) -> list[int]:
        """The ``active`` column of each row about ``ip``."""
        if not self.db.exists():
            return []
        connection = sqlite3.connect(self.db)
        try:
            found = connection.execute("SELECT active FROM threats WHERE ip = ?", (ip,))
            return [active for (active,) in found]
        finally:
            connection.close()

    def expire(self, ip: str) -> None:
        connection = sqlite3.connect(self.db)
        try:
            with connection:
                connection.execute(
                    "UPDATE threats SET expires_at = '2000-01-01T00:00:00+00:00' WHERE ip = ?",
                    (ip,),
                )
        finally:
            connection.close()


def wait_until(happened: Callable[[], bool]) -> bool:
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if happened():
            return True
        time.sleep(0.3)
    return False


def stop(process: subprocess.Popen[bytes]) -> int:
    process.send_signal(signal.SIGTERM)
    try:
        return process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.wait()


def check_health(run: Run) -> None:
    """Read only: the right version, installed, and able to run."""
    code = "from importlib.metadata import version; print(version('hawksift'))"
    version = subprocess.run(
        [str(run.python), "-c", code], check=True, shell=False, capture_output=True, text=True
    ).stdout.strip()
    declared = f'\nversion = "{version}"\n' in (ROOT / "pyproject.toml").read_text("utf-8")
    run.record(f"installed version {version} is the one in pyproject.toml", declared)
    shown = run.command("--help")
    run.record("--help works", shown.returncode == 0 and "--auto-block" in shown.stdout)


def check_blocking(run: Run, simulated: Run) -> None:
    """The same attack against ``--auto-block`` and, for the whole time, ``--dry-run``."""
    dry = simulated.start("--dry-run")
    process = None
    try:
        process = run.start("--auto-block")
        simulated.attack(ATTACKER)
        # They go together: once the last one is blocked, the others had their chance.
        run.attack(PROTECTED)
        run.attack(INJECTOR, user=f"invalid user x from {INJECTED}")
        run.attack(ATTACKER)
        done = wait_until(lambda: 1 in run.rows(ATTACKER) and 1 in run.rows(INJECTOR))
        run.record(
            "an attack ends in one ufw rule and one active row",
            done and run.rule_calls("prepend", ATTACKER) == 1 and run.rows(ATTACKER) == [1],
        )
        broken = run.out / "broken"
        broken.touch()
        run.attack(LAST)
        failed = wait_until(lambda: run.rule_calls("prepend", LAST) > 0)
        time.sleep(1)
        run.record("if ufw fails, no active row is left", failed and 1 not in run.rows(LAST))
        broken.unlink()
        run.expire(ATTACKER)
        run.record(
            "an expired block is removed from ufw and from the database",
            wait_until(lambda: run.rows(ATTACKER) == [0])
            and run.rule_calls("delete", ATTACKER) == 1,
        )
        run.record(
            "an IP in the whitelist is not blocked",
            done and not any(PROTECTED in call for call in run.ufw()) and not run.rows(PROTECTED),
        )
        run.record(
            "an IP written inside a user name is not blocked",
            done
            and run.rule_calls("prepend", INJECTOR) == 1
            and not any(INJECTED in call for call in run.ufw())
            and not run.rows(INJECTED),
        )
        run.record("--dry-run reports the attack", "Simulated action" in simulated.printed())
        run.record(
            "--dry-run does not call ufw or save a row",
            dry.poll() is None and not (simulated.ufw() or simulated.rows(ATTACKER)),
        )
    finally:
        codes = [stop(started) for started in (process, dry) if started is not None]
    run.record("SIGTERM ends it with code 0", codes == [0, 0])


def check_restart(run: Run) -> None:
    run.expire(INJECTOR)
    process = run.start("--auto-block")
    try:
        undone = wait_until(lambda: run.rows(INJECTOR) == [0])
        run.record(
            "a block that expired while it was stopped is removed at the next start",
            undone and run.rule_calls("delete", INJECTOR) == 1,
        )
    finally:
        stop(process)


def check_benchmark(run: Run) -> None:
    shown = run.command("evaluate", "--seed", "42", "--hours", "6", "--json")
    (run.out / "benchmark.json").write_text(shown.stdout, encoding="utf-8")
    ok = shown.returncode == 0
    run.record("the benchmark finds every attacker", ok and json.loads(shown.stdout)["recall"] == 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="new directory for the evidence")
    args = parser.parse_args(argv)
    if os.name == "nt":
        print("On Windows use scripts/e2e_wsl.ps1: this one needs a fake ufw", file=sys.stderr)
        return 2
    # So that a SIGTERM also stops what was started and deletes what was installed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    out = (args.out or Path(tempfile.mkdtemp(prefix="hawksift-verify-"))).resolve()
    if args.out:
        out.mkdir(parents=True)
    results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="hawksift-install-") as work:
        run = Run(out, Path(work), results)
        simulated = Run(out / "dry-run", Path(work), results)
        run.install()
        check_health(run)
        check_blocking(run, simulated)
        check_restart(run)
        check_benchmark(run)
        # HawkSift prints one on purpose for each ufw failure, and only LAST had one.
        output = run.printed() + simulated.printed()
        run.record(
            "no unexpected traceback in the output",
            output.count("Traceback") == output.count("Could not run the UFW command") == 1,
        )
    failed = [name for name, ok in results.items() if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} passed. Evidence: {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
