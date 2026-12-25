"""LogTailer: invalid bytes, rotation without losing lines, and truncation."""

from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from hawksift.services.tailer import LogTailer


class _Stop(Exception):
    """End of the test script."""


def _run(path: Path, actions: list[Callable[[], None]]) -> list[str]:
    """Follows ``path`` running one action on each wait (no new data).

    Real waits are replaced by a deterministic script: each time the tailer finds no
    data and is about to sleep, the next action runs; when they run out it stops. A
    line the tailer never reads does not appear in the output.
    """
    script = iter(actions)

    def fake_sleep(_seconds: float) -> None:
        action = next(script, None)
        if action is None:
            raise _Stop
        action()

    lines: list[str] = []
    with patch("hawksift.services.tailer.time.sleep", side_effect=fake_sleep):
        try:
            for line in LogTailer(path, poll_interval=0.01).follow():
                lines.append(line)
        except _Stop:
            pass
    return lines


def _append(path: Path, data: bytes) -> Callable[[], None]:
    def action() -> None:
        with path.open("ab") as file:
            file.write(data)

    return action


def test_invalid_utf8_bytes_are_replaced_instead_of_crashing(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()

    lines = _run(path, [_append(path, b"Failed password \xff\xfe from 203.0.113.1\nnext\n")])

    assert lines == ["Failed password �� from 203.0.113.1\n", "next\n"]


def test_first_open_skips_history_but_rotated_file_is_read_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.write_text("historic line\n", encoding="utf-8")

    def rotate_with_content() -> None:
        # Line written to the old file right before rotating it.
        _append(path, b"before-rotation\n")()
        path.rename(tmp_path / "auth.log.1")
        # The new file already has lines when the tailer detects the rotation.
        path.write_text("rotated-1\nrotated-2\n", encoding="utf-8")

    lines = _run(path, [_append(path, b"live\n"), rotate_with_content])

    assert lines == ["live\n", "before-rotation\n", "rotated-1\n", "rotated-2\n"]


def test_truncated_file_is_read_again_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()

    def truncate_and_write() -> None:
        # copytruncate: same inode, size smaller than the current position.
        with path.open("w", encoding="utf-8") as file:
            file.write("after-truncate\n")

    lines = _run(path, [_append(path, b"aaaaaaaaaa\nbbbbbbbbbb\n"), truncate_and_write])

    assert lines == ["aaaaaaaaaa\n", "bbbbbbbbbb\n", "after-truncate\n"]


def test_waits_for_missing_file_then_reads_it_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"

    lines = _run(path, [lambda: path.write_text("first\n", encoding="utf-8")])

    # The file did not exist at startup: all its content is new and is not skipped.
    assert lines == ["first\n"]


def test_on_idle_is_called_whenever_there_is_no_new_data(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()
    idle_calls: list[int] = []
    lines: list[str] = []
    script = iter([_append(path, b"one\n"), lambda: None])

    def fake_sleep(_seconds: float) -> None:
        action = next(script, None)
        if action is None:
            raise _Stop
        action()

    with patch("hawksift.services.tailer.time.sleep", side_effect=fake_sleep):
        try:
            for line in LogTailer(path, poll_interval=0.01).follow(
                on_idle=lambda: idle_calls.append(len(lines))
            ):
                lines.append(line)
        except _Stop:
            pass

    assert lines == ["one\n"]
    assert idle_calls == [0, 1, 1]  # before each wait without data


def test_a_half_written_line_is_not_returned_until_it_is_complete(tmp_path: Path) -> None:
    # Cut there, the line would end in the IP that the user name carries.
    path = tmp_path / "auth.log"
    path.touch()
    start = b"Invalid user x from 198.51.100.7 port 22"
    rest = b" from 203.0.113.66 port 4000\n"

    lines = _run(path, [_append(path, start), _append(path, rest)])

    assert lines == [(start + rest).decode()]


def test_a_half_written_line_is_dropped_when_the_file_is_rotated(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()

    def rotate() -> None:
        path.rename(tmp_path / "auth.log.1")
        path.write_text("new\n", encoding="utf-8")

    assert _run(path, [_append(path, b"cut sho"), rotate]) == ["new\n"]


def test_the_rest_of_a_line_half_written_at_startup_is_dropped(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.write_bytes(b"old\nsshd[1]: Invalid user ")

    lines = _run(path, [_append(path, b"x from 203.0.113.66"), _append(path, b" port 1\nnext\n")])

    assert lines == ["next\n"]
