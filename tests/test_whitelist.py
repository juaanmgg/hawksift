"""A whitelist that cannot be read as the person wrote it is never taken as good."""

import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.services.whitelist import Whitelist, WhitelistError

PROTECTED = "203.0.113.10"


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "whitelist.txt"


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_a_file_saved_with_notepad_protects_its_first_entry(
    path: Path, encoding: str, newline: str
) -> None:
    path.write_bytes(newline.join([PROTECTED, "10.0.0.0/8", ""]).encode(encoding))

    whitelist = Whitelist.from_file(path, strict=True)

    assert PROTECTED in whitelist
    assert "10.1.2.3" in whitelist


@pytest.mark.parametrize(
    "content",
    [
        f"{PROTECTED}\n".encode("utf-16"),  # PowerShell's ">"
        f"{PROTECTED}\n".encode("utf-16-le"),
        f"{PROTECTED}  # mi oficina en Málaga\n".encode("latin-1"),
    ],
)
@pytest.mark.parametrize("strict", [False, True])
def test_a_file_in_another_encoding_is_refused(path: Path, content: bytes, strict: bool) -> None:
    path.write_bytes(content)

    with pytest.raises(WhitelistError, match="UTF-8"):
        Whitelist.from_file(path, strict=strict)


@pytest.mark.parametrize("required", [False, True])
def test_a_directory_is_refused(tmp_path: Path, required: bool) -> None:
    """Docker creates one when the file it has to mount does not exist."""
    with pytest.raises(WhitelistError, match="cannot be read"):
        Whitelist.from_file(tmp_path, required=required)


def test_a_missing_file_is_refused_only_when_required(path: Path) -> None:
    assert "127.0.0.1" in Whitelist.from_file(path)
    with pytest.raises(WhitelistError, match="does not exist"):
        Whitelist.from_file(path, required=True)


def test_strict_says_which_lines_are_invalid_but_not_what_they_say(path: Path) -> None:
    """It may be the wrong file, for example one with keys."""
    path.write_text(f"{PROTECTED}\nmy-secret\n\n10.0.0.1-10.0.0.9 # x\n", encoding="utf-8")

    with pytest.raises(WhitelistError, match=r"line 2, line 4\)") as error:
        Whitelist.from_file(path, strict=True)

    assert "my-secret" not in str(error.value)


def test_strict_does_not_list_thousands_of_lines(path: Path) -> None:
    path.write_text("x\n" * 5000, encoding="utf-8")

    with pytest.raises(WhitelistError, match="and 4990 more") as error:
        Whitelist.from_file(path, strict=True)

    assert len(str(error.value)) < 500


@pytest.mark.parametrize("line_break", ["\u2028", "\x0b", "\x85"])
def test_a_comment_ends_at_any_line_break(path: Path, line_break: str) -> None:
    path.write_text(f"10.0.0.1 # office{line_break}{PROTECTED}\n", encoding="utf-8")

    assert PROTECTED in Whitelist.from_file(path, strict=True)


@pytest.mark.parametrize(
    "entry", ["::ffff:203.0.113.10/32", "::ffff:203.0.113.0/24", "::ffff:0:0/95", "::203.0.113.10"]
)
def test_an_ipv4_written_as_ipv6_that_would_protect_nothing_is_invalid(entry: str) -> None:
    assert Whitelist().add(entry) is False


@pytest.mark.parametrize("entry", ["203.0.113.10/0.0.0.0", "::/0"])
def test_an_entry_that_covers_every_address_warns(
    path: Path, caplog: pytest.LogCaptureFixture, entry: str
) -> None:
    path.write_text(f"{entry}\n", encoding="utf-8")

    Whitelist.from_file(path)

    assert "protects every IPv" in caplog.text


@pytest.mark.parametrize(
    ("entry", "inside", "outside"),
    [
        ("::ffff:203.0.113.10", "203.0.113.10", "203.0.113.11"),
        ("::ffff:203.0.113.0/120", "203.0.113.99", "203.0.114.1"),
        ("::ffff:0:0/96", "203.0.113.99", "2001:db8::1"),
    ],
)
def test_an_ipv4_written_as_ipv6_protects_the_ipv4(entry: str, inside: str, outside: str) -> None:
    whitelist = Whitelist([entry])

    assert inside in whitelist
    assert f"::ffff:{inside}" in whitelist
    assert outside not in whitelist


def run_cli(tmp_path: Path, *arguments: str) -> tuple[int, MagicMock]:
    """Exit code, and the tailer: it is only used if HawkSift got to start."""
    tailer = MagicMock()
    tailer.follow.return_value = iter(())
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.RollbackWorker"),
    ):
        database = str(tmp_path / "threats.db")
        code = cli.main(["--log", "auth.log", "--db", database, *arguments])
    return code, tailer


@pytest.mark.parametrize(
    ("content", "arguments", "starts"),
    [
        (None, [], True),
        (None, ["--auto-block"], False),
        (None, ["--whitelist", "whitelist.txt"], False),
        (None, ["--whitelist", "whitelist.txt", "--dry-run"], False),
        ("", ["--auto-block"], True),
        ("not-an-ip\n", [], True),
        ("not-an-ip\n", ["--auto-block"], False),
        (f"{PROTECTED}\n", ["--auto-block"], True),
    ],
)
def test_cli_only_starts_with_a_whitelist_it_can_trust(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    content: str | None,
    arguments: list[str],
    starts: bool,
) -> None:
    monkeypatch.chdir(tmp_path)
    if content is not None:
        Path("whitelist.txt").write_text(content, encoding="utf-8")

    code, tailer = run_cli(tmp_path, *arguments)

    assert code == (0 if starts else 1)
    assert tailer.follow.called is starts
    assert Path("threats.db").exists() is starts
    assert ("Not starting" in caplog.text) is not starts


def test_blocking_with_an_empty_whitelist_warns(
    path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path.write_text("# nothing yet\n", encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        Whitelist.from_file(path, strict=True)

    assert "protects no address of yours" in caplog.text
