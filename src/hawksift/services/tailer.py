"""Polling log reader with rotation and truncation detection."""

import logging
import os
import sys
import time
from collections.abc import Callable, Generator
from pathlib import Path
from typing import TextIO

LOGGER = logging.getLogger(__name__)


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _GENERIC_READ = 0x80000000
    # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    _SHARE_ALL = 0x1 | 0x2 | 0x4
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_file = _kernel32.CreateFileW
    _create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _create_file.restype = wintypes.HANDLE

    def _open_text(path: Path) -> TextIO:
        """Opens without stopping another process from renaming or deleting the file.

        Python's ``open()`` does not share the delete permission on Windows, so the
        program that writes the log could not rotate it while HawkSift follows it.
        """
        handle = _create_file(
            str(path),
            _GENERIC_READ,
            _SHARE_ALL,
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            raise OSError(None, ctypes.FormatError(error), str(path), error)
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
        return open(fd, encoding="utf-8", errors="replace")

else:

    def _open_text(path: Path) -> TextIO:
        return path.open(encoding="utf-8", errors="replace")


class LogTailer:
    """Follows a file from its end and reopens rotated or truncated files.

    - Only the first open seeks to the end (and only if the file already existed at
      startup); a new file after a rotation is read from the beginning.
    - If the file is truncated (``copytruncate``), it is read again from the start.
    - A line is only returned once it is complete: cut short, it could end in text the
      client wrote and be read as another line. If its file is rotated or truncated
      before that, or it was half written at startup, it is dropped.
    - Bytes that are not valid UTF-8 are replaced with U+FFFD instead of stopping the
      process.
    """

    def __init__(self, path: str | Path, poll_interval: float = 0.5) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        self.path = Path(path)
        self.poll_interval = poll_interval

    def _open(self) -> TextIO:
        return _open_text(self.path)

    @staticmethod
    def _byte_position(file_handle: TextIO) -> int:
        # ``tell()`` in text mode returns an opaque cookie; the binary buffer's position
        # never exceeds the size the file had when it was read.
        return file_handle.buffer.tell()

    def follow(self, on_idle: Callable[[], None] | None = None) -> Generator[str, None, None]:
        """Yields new lines without blocking the process indefinitely.

        ``on_idle`` is called before each wait without data, so the consumer can do
        periodic work even when no lines arrive.
        """
        file_handle: TextIO | None = None
        identity: tuple[int, int] | None = None
        start_at_end = self.path.exists()
        partial = ""
        skip_first = False
        try:
            while True:
                try:
                    stat = self.path.stat()
                except FileNotFoundError:
                    if on_idle is not None:
                        on_idle()
                    time.sleep(self.poll_interval)
                    continue

                current_identity = (stat.st_dev, stat.st_ino)
                if file_handle is None or current_identity != identity:
                    if file_handle is not None:
                        # Rotation: drain whatever is left in the previous file.
                        while remaining := file_handle.readline():
                            partial += remaining
                            if partial.endswith("\n"):
                                if not skip_first:
                                    yield partial
                                partial = ""
                                skip_first = False
                        partial = ""
                        skip_first = False
                        file_handle.close()
                        LOGGER.info("Log rotation detected", extra={"path": str(self.path)})
                    file_handle = self._open()
                    if start_at_end and (size := file_handle.seek(0, os.SEEK_END)):
                        # From the last byte: the first "line" is either the line break
                        # that ends the history or the rest of a half-written line.
                        file_handle.seek(size - 1)
                        skip_first = True
                    start_at_end = False
                    identity = current_identity
                    LOGGER.info("Following log file", extra={"path": str(self.path)})
                elif stat.st_size < self._byte_position(file_handle):
                    LOGGER.warning(
                        "Log file truncated; reading again from the beginning",
                        extra={"path": str(self.path)},
                    )
                    file_handle.seek(0)
                    partial = ""
                    skip_first = False

                line = file_handle.readline()
                if line:
                    partial += line
                    if partial.endswith("\n"):
                        if not skip_first:
                            yield partial
                        partial = ""
                        skip_first = False
                    continue

                if on_idle is not None:
                    on_idle()
                time.sleep(self.poll_interval)
        finally:
            if file_handle is not None:
                file_handle.close()
