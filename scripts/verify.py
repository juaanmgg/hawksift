"""Uses HawkSift like a user would, with a fake ``ufw``, and keeps the evidence.

Usage: python scripts/verify.py [--out DIRECTORY]

It installs the package from this repository in a new virtual environment and runs the real
``hawksift`` command on a log that grows. The real firewall is never touched: the PATH has
nothing but a fake ``ufw``, and its connections go to a proxy that only takes notes. Linux and macOS only. Uses only the standard library.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import venv
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 75.0  # the rollback looks for expired blocks every 60 s

ATTACKER = "203.0.113.50"
PROTECTED = ("198.51.100.7", "192.0.2.200")  # by range and by address
INJECTED = "192.0.2.1"
INJECTOR = "203.0.113.60"
LAST = "203.0.113.70"
LOCATED = "203.0.113.80"
CUT = "203.0.113.90"

# Records each call. While a file called "slow" or "broken" is next to the record, it takes
# a while or fails.
FAKE_UFW = """#!/bin/sh
echo "$*" >> "$HAWKSIFT_UFW_CALLS"
[ ! -e "${HAWKSIFT_UFW_CALLS%/*}/slow" ] || /bin/sleep 5
[ ! -e "${HAWKSIFT_UFW_CALLS%/*}/broken" ]
"""


PROCESSES: list[subprocess.Popen[bytes]] = []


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
        self.connections = out / "connections.txt"
        self.results = results
        out.mkdir(exist_ok=True)
        for path in (self.calls, self.log, self.output):
            path.touch()
        # As Notepad may save it: a mark before the first entry and Windows line endings.
        self.whitelist.write_bytes(b"\xef\xbb\xbf198.51.100.0/24\r\n::ffff:192.0.2.200\r\n")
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
        command = [str(self.hawksift), *arguments]
        try:
            return subprocess.run(
                command,
                env=self.env,
                cwd=self.out,
                check=False,
                shell=False,
                capture_output=True,
                text=True,
                timeout=20,
            )
        except subprocess.TimeoutExpired:  # it started to monitor and it should not have
            return subprocess.CompletedProcess(command, -1, "", "")

    def start(self, *mode: str) -> subprocess.Popen[bytes]:
        """Starts monitoring and waits until it has opened the log."""
        seen = self.printed().count("Monitoring log file")
        with self.output.open("ab") as output:
            process = subprocess.Popen(
                [
                    *(str(self.hawksift), "--log", str(self.log), "--db", str(self.db)),
                    *("--whitelist", str(self.whitelist), *mode),
                ],
                env=self.env,
                cwd=self.out,
                stdout=output,
                stderr=subprocess.STDOUT,
                shell=False,
            )
        PROCESSES.append(process)
        started = wait_until(lambda: self.printed().count("Monitoring log file") > seen)
        time.sleep(1)  # the message comes just before it opens the log and goes to its end
        if not started or process.poll() is not None:
            raise SystemExit(f"HawkSift did not start: see {self.output}")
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

    def touched(self, *ips: str) -> bool:
        """Whether any of ``ips`` got to the firewall or to the database."""
        return any(ip in call.split() for ip in ips for call in self.ufw()) or any(
            self.rows(ip) for ip in ips
        )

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

    def hours_left(self, ip: str) -> float:
        connection = sqlite3.connect(self.db)
        try:
            query = "SELECT expires_at FROM threats WHERE ip = ?"
            row = connection.execute(query, (ip,)).fetchone()
        finally:
            connection.close()
        if row is None:
            return float("nan")  # no comparison with it is true
        return (datetime.fromisoformat(row[0]) - datetime.now(timezone.utc)).total_seconds() / 3600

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


def watch_network(run: Run) -> None:
    """Points HawkSift to a proxy that writes down who it asked for and lets nothing out."""

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            request = self.rfile.readline().decode(errors="replace").strip()
            blocked = run.rule_calls("prepend", LOCATED) > 0
            with run.connections.open("a", encoding="utf-8") as notes:
                notes.write(f"{request} | {LOCATED} already blocked: {blocked}\n")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    run.connections.touch()
    run.env["ALL_PROXY"] = f"http://127.0.0.1:{server.server_address[1]}"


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


def kill_all() -> None:
    """Whatever happened, nothing keeps running; a second Ctrl+C cannot cut it short."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    for process in PROCESSES:
        if process.poll() is None:
            process.kill()
            process.wait()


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


def check_whitelist(run: Run) -> None:
    """HawkSift does not start to block with a whitelist that does not say what it seems."""
    broken = {
        "missing": None,
        "invalid": b"my-office.example\n",
        "UTF-16": "10.0.0.1".encode("utf-16"),
    }
    for name, content in broken.items():
        path = run.out / f"whitelist-{name}.txt"
        if content is not None:
            path.write_bytes(content)
        files = ("--log", str(run.log), "--db", str(run.db), "--whitelist", str(path))
        shown = run.command(*files, "--auto-block")
        run.record(
            f"--auto-block does not start with a whitelist that is {name}",
            shown.returncode == 1 and "Not starting" in shown.stderr and not run.db.exists(),
        )


def check_blocking(run: Run, watched: dict[str, Run]) -> None:
    """The same attack with ``--auto-block`` and, for the whole time, in the modes that watch."""
    started = [other.start(*mode.split()) for mode, other in watched.items()]
    started.append(run.start("--auto-block"))
    for other in watched.values():
        other.attack(ATTACKER)
    # They go together: once the last one is blocked, the others had their chance.
    for ip in PROTECTED:
        run.attack(ip)
    run.attack(INJECTOR, user=f"invalid user x from {INJECTED}")
    run.attack(ATTACKER)
    done = wait_until(lambda: 1 in run.rows(ATTACKER) and 1 in run.rows(INJECTOR))
    run.record("the block lasts 24 h", done and 23.9 < run.hours_left(ATTACKER) <= 24)
    broken = run.out / "broken"
    broken.touch()
    run.attack(LAST)
    failed = wait_until(lambda: run.rule_calls("prepend", LAST) > 0)
    time.sleep(1)
    run.record(
        "if ufw cannot block, the block is not taken as done", failed and run.hours_left(LAST) <= 0
    )
    broken.unlink()
    before = run.rule_calls("delete", LAST)
    run.expire(ATTACKER)  # now, so that both go in the same pass
    cleaned = wait_until(lambda: run.rows(LAST) == [0])
    run.record(
        "what a failed ufw may have left is removed when it works again",
        cleaned and run.rule_calls("delete", LAST) > before,
    )
    undone = wait_until(lambda: run.rows(ATTACKER) == [0])
    time.sleep(1)  # the rest of the same pass
    run.record(
        "an expired block is removed from ufw and from the database",
        undone and run.rule_calls("delete", ATTACKER) == 1,
    )
    run.record(
        "a block that has not expired stays",
        run.rows(INJECTOR) == [1] and run.rule_calls("delete", INJECTOR) == 0,
    )
    run.record(
        "each attack ends in one ufw rule and one row",
        all(
            run.rule_calls("prepend", ip) == 1 and len(run.rows(ip)) == 1
            for ip in (ATTACKER, INJECTOR)
        ),
    )
    run.record("the IPs in the whitelist are not blocked", done and not run.touched(*PROTECTED))
    run.record(
        "an IP written inside a user name is not blocked", done and not run.touched(INJECTED)
    )
    for mode, other in watched.items():
        name = mode or "no option"
        run.record(f"{name}: reports the attack", "Simulated action" in other.printed())
        run.record(
            f"{name}: says which IP and why",
            re.search(
                rf"Simulated action: ip={ATTACKER} type=.+ severity=.+ reason=", other.printed()
            )
            is not None,
        )
        quiet = not (other.ufw() or other.touched(ATTACKER))
        run.record(f"{name}: does not call ufw or save a row", quiet)
    run.record("nothing stopped by itself", all(one.poll() is None for one in started))
    codes = [stop(process) for process in started]
    run.record("SIGTERM ends it with code 0", not any(codes))


def check_restart(run: Run) -> None:
    run.expire(INJECTOR)
    run.record("nothing connects to the network", not run.connections.read_text("utf-8"))
    process = run.start("--auto-block", "--geoip")
    undone = wait_until(lambda: run.rows(INJECTOR) == [0])
    run.record(
        "a block that expired while it was stopped is removed at the next start",
        undone and run.rule_calls("delete", INJECTOR) == 1,
    )
    run.attack(LOCATED)
    asked = wait_until(lambda: "\n" in run.connections.read_text("utf-8"))
    first = run.connections.read_text("utf-8").split("\n")[0]
    run.record(
        "--geoip asks ipwhois.app, and only after blocking",
        asked and "ipwhois.app" in first and first.endswith("True") and 1 in run.rows(LOCATED),
    )
    (run.out / "slow").touch()
    run.attack(CUT)
    blocking = wait_until(lambda: run.rule_calls("prepend", CUT) == 1)
    process.kill()
    process.wait()
    run.record(
        "killed while it blocks, it leaves a row that expires soon and undoes the rule",
        blocking and run.rows(CUT) == [1] and run.hours_left(CUT) < 0.1,
    )
    (run.out / "slow").unlink()


def check_benchmark(run: Run) -> None:
    baseline = ["--baseline", str(ROOT / "bench" / "baseline.json")]
    shown = run.command("evaluate", "--seed", "42", "--hours", "6", *baseline)
    (run.out / "benchmark.txt").write_text(shown.stdout + shown.stderr, encoding="utf-8")
    run.record("the benchmark is not worse than the baseline", shown.returncode == 0)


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
        watched = {
            "": Run(out / "no-option", Path(work), results),
            "--dry-run": Run(out / "dry-run", Path(work), results),
        }
        try:
            run.install()
            watch_network(run)
            check_health(run)
            check_whitelist(run)
            check_blocking(run, watched)
            check_restart(run)
            check_benchmark(run)
        finally:
            kill_all()  # before the fake ufw is deleted
        # HawkSift prints one on purpose for each ufw failure, and LAST had at least two.
        output = "".join(one.printed() for one in (run, *watched.values()))
        run.record(
            "no unexpected traceback in the output",
            output.count("Traceback") == output.count("Could not run the UFW command") >= 2,
        )
    failed = [name for name, ok in results.items() if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} passed. Evidence: {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
