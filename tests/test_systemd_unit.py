"""The example systemd unit runs a command the CLI accepts, in simulation mode."""

import shlex
from pathlib import Path

from hawksift import cli

ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / "packaging" / "systemd" / "hawksift.service"


def _directives() -> dict[str, str]:
    directives: dict[str, str] = {}
    for line in UNIT.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith(("#", ";")):
            key, value = line.split("=", 1)
            directives[key.strip()] = value.strip()
    return directives


def test_unit_command_is_accepted_by_the_cli_and_does_not_block() -> None:
    command = shlex.split(_directives()["ExecStart"])

    assert command[0] == "/opt/hawksift/bin/hawksift"
    args = cli.build_parser().parse_args(command[1:])
    assert args.journal is True
    assert args.auto_block is False, "blocking must stay opt-in"
    assert args.db.startswith("/var/lib/hawksift/")
    assert args.whitelist.startswith("/etc/hawksift/")


def test_unit_keeps_state_in_its_own_directories_and_restarts() -> None:
    directives = _directives()

    assert directives["StateDirectory"] == "hawksift"
    assert directives["ConfigurationDirectory"] == "hawksift"
    assert directives["Restart"] == "on-failure"
    assert directives["WantedBy"] == "multi-user.target"


def test_readme_quickstart_installs_the_unit() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "## Quickstart" in readme
    assert "packaging/systemd/hawksift.service" in readme
    assert "systemctl enable --now hawksift" in readme
