"""Reads new lines from the systemd journal through ``journalctl --follow``.

Debian 12 and other recent distributions no longer write ``/var/log/auth.log`` by
default: SSH failures only reach the journal. ``journalctl --output=short`` prints them
in the same format as a syslog file, so the rest of the pipeline does not change.
"""

import logging
import queue
import subprocess
import threading
from collections.abc import Callable, Generator, Sequence
from typing import IO

LOGGER = logging.getLogger(__name__)

JOURNALCTL = "journalctl"
_STOP_TIMEOUT = 5.0


class JournalUnavailableError(RuntimeError):
    """``journalctl`` could not be started or stopped unexpectedly."""


def build_journal_command(units: Sequence[str] = ()) -> list[str]:
    """Argument list for ``journalctl``: only new lines, syslog format, no pager."""
    command = [JOURNALCTL, "--follow", "--lines=0", "--output=short", "--no-pager"]
    for unit in units:
        command += ["--unit", unit]
    return command


def _pump(stream: IO[str], lines: "queue.Queue[str | None]") -> None:
    """Moves lines from the pipe to the queue; ``None`` marks the end of the output."""
    try:
        for line in stream:
            lines.put(line)
    finally:
        lines.put(None)


class JournalTailer:
    """Follows the journal and calls ``on_idle`` when no lines arrive.

    The pipe is read in a background thread so the main loop can wait with a timeout
    on every platform and keep analyzing the window during silences.
    """

    def __init__(
        self,
        units: Sequence[str] = (),
        poll_interval: float = 0.5,
        command: Sequence[str] | None = None,
    ) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        self.command = list(command) if command is not None else build_journal_command(units)
        self.poll_interval = poll_interval

    def _start(self) -> "subprocess.Popen[str]":
        try:
            return subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )
        except OSError as error:
            raise JournalUnavailableError(
                f"Could not start {self.command[0]}: {error.strerror or error}"
            ) from error

    @staticmethod
    def _stop(process: "subprocess.Popen[str]") -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.stdout is not None:
            process.stdout.close()

    def follow(self, on_idle: Callable[[], None] | None = None) -> Generator[str, None, None]:
        """Yields journal lines until ``journalctl`` stops, which is an error."""
        process = self._start()
        assert process.stdout is not None
        lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(
            target=_pump, args=(process.stdout, lines), name="journal-reader", daemon=True
        ).start()
        LOGGER.info("Following the systemd journal", extra={"command": " ".join(self.command)})
        try:
            while True:
                try:
                    line = lines.get(timeout=self.poll_interval)
                except queue.Empty:
                    if on_idle is not None:
                        on_idle()
                    continue
                if line is None:
                    code = process.wait()
                    raise JournalUnavailableError(
                        f"{self.command[0]} stopped with exit code {code}; check that the "
                        "user can read the journal (root or the systemd-journal group)"
                    )
                yield line
        finally:
            self._stop(process)
