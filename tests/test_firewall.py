import subprocess
from unittest.mock import patch

import pytest

from hawksift.adapters.firewall.netsh import NetshAdapter
from hawksift.adapters.firewall.ufw import UfwAdapter


def test_ufw_block_and_unblock_commands() -> None:
    with patch("hawksift.adapters.firewall.ufw.subprocess.run") as run:
        assert UfwAdapter().block_ip("203.0.113.10") is True
        run.assert_called_once_with(
            ["ufw", "prepend", "deny", "from", "203.0.113.10", "to", "any"],
            check=True,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        run.reset_mock()
        assert UfwAdapter().unblock_ip("203.0.113.10") is True
        run.assert_called_once_with(
            ["ufw", "delete", "deny", "from", "203.0.113.10", "to", "any"],
            check=True,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


@pytest.mark.parametrize("ip", ["203.0.113.10", "2001:db8::10"])
def test_ufw_block_prepends_rule_and_unblock_deletes_the_same_rule(ip: str) -> None:
    """The rule must go ahead of any earlier ``allow`` (e.g. 22/tcp)."""
    with patch("hawksift.adapters.firewall.ufw.subprocess.run") as run:
        UfwAdapter().block_ip(ip)
        block_command = run.call_args.args[0]
        UfwAdapter().unblock_ip(ip)
        unblock_command = run.call_args.args[0]

    assert block_command[:2] == ["ufw", "prepend"]
    assert block_command[2:] == ["deny", "from", ip, "to", "any"]
    # ``ufw delete <rule>`` identifies the rule by its specification, not its position.
    assert unblock_command == ["ufw", "delete", *block_command[2:]]


def test_ufw_returns_false_for_execution_errors() -> None:
    with patch(
        "hawksift.adapters.firewall.ufw.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "ufw"),
    ):
        assert UfwAdapter().block_ip("203.0.113.10") is False
    with patch(
        "hawksift.adapters.firewall.ufw.subprocess.run",
        side_effect=FileNotFoundError,
    ):
        assert UfwAdapter().unblock_ip("203.0.113.10") is False
    assert UfwAdapter().block_ip("not-an-ip") is False


def test_netsh_block_and_unblock_commands() -> None:
    with patch("hawksift.adapters.firewall.netsh.subprocess.run") as run:
        assert NetshAdapter().block_ip("198.51.100.10") is True
        run.assert_called_once_with(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=SOC_198.51.100.10",
                "dir=in",
                "action=block",
                "remoteip=198.51.100.10",
            ],
            check=True,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        run.reset_mock()
        assert NetshAdapter().unblock_ip("198.51.100.10") is True
        run.assert_called_once_with(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=SOC_198.51.100.10"],
            check=True,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def test_netsh_returns_false_for_execution_errors() -> None:
    with patch(
        "hawksift.adapters.firewall.netsh.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "netsh"),
    ):
        assert NetshAdapter().block_ip("198.51.100.10") is False
    with patch(
        "hawksift.adapters.firewall.netsh.subprocess.run",
        side_effect=FileNotFoundError,
    ):
        assert NetshAdapter().unblock_ip("198.51.100.10") is False
    assert NetshAdapter().unblock_ip("not-an-ip") is False


@pytest.mark.parametrize(
    ("rule_exists", "service_runs", "undone"),
    [(False, True, True), (True, True, False), (False, False, False)],
)
def test_netsh_unblock_of_a_rule_that_does_not_exist_is_done(
    rule_exists: bool, service_runs: bool, undone: bool
) -> None:
    """``delete rule`` fails the same without the rule, without permission or without service."""

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if "delete" in command:
            raise subprocess.CalledProcessError(1, command)
        if command[2:] == ["show", "currentprofile"]:
            return subprocess.CompletedProcess(command, 0 if service_runs else 1)
        assert command[2:] == ["firewall", "show", "rule", "name=SOC_198.51.100.10"]
        return subprocess.CompletedProcess(command, 0 if rule_exists else 1)

    with patch("hawksift.adapters.firewall.netsh.subprocess.run", side_effect=run):
        assert NetshAdapter().unblock_ip("198.51.100.10") is undone


@pytest.mark.parametrize(
    ("ip", "added", "undone"),
    [
        ("2001:db8::5", "ufw deny from 203.0.113.10", True),
        ("2001:db8::5", None, False),
        ("2001:0db8::5", "ufw deny from 2001:db8::5", False),
        ("203.0.113.1", "ufw deny from 203.0.113.10", True),
        ("203.0.113.1", "ufw allow 22/tcp\nufw deny from 203.0.113.1", False),
    ],
)
def test_a_refused_block_is_undone_only_if_ufw_lists_no_such_rule(
    ip: str, added: str | None, undone: bool
) -> None:
    """With IPv6 off ufw refuses to delete an IPv6 rule, and it would be retried forever."""

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if command == ["ufw", "show", "added"] and added is not None:
            return subprocess.CompletedProcess(command, 0, stdout=f"Added user rules:\n{added}\n")
        raise subprocess.CalledProcessError(1, command)

    with patch("hawksift.adapters.firewall.ufw.subprocess.run", side_effect=run):
        assert UfwAdapter().undo_refused_block(ip) is undone
        assert UfwAdapter().unblock_ip(ip) is False  # a rule that was there may be hidden


def test_without_ufw_a_refused_block_leaves_nothing_to_undo() -> None:
    with patch("hawksift.adapters.firewall.ufw.subprocess.run", side_effect=FileNotFoundError):
        assert UfwAdapter().undo_refused_block("203.0.113.10") is True
        assert UfwAdapter().unblock_ip("203.0.113.10") is False
