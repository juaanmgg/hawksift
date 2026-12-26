"""Safe adapter for Windows netsh."""

import ipaddress
import logging
import subprocess

from hawksift.adapters.firewall.base import FirewallAdapter

LOGGER = logging.getLogger(__name__)


class NetshAdapter(FirewallAdapter):
    """Runs netsh rules without going through a shell."""

    @staticmethod
    def _run(command: list[str]) -> bool:
        try:
            subprocess.run(
                command,
                check=True,
                shell=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            LOGGER.exception("Could not run the netsh command")
            return False
        return True

    @staticmethod
    def _valid_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False
        return True

    def block_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        return self._run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name=SOC_{ip}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
        )

    def unblock_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        rule = f"name=SOC_{ip}"
        if self._run(["netsh", "advfirewall", "firewall", "delete", "rule", rule]):
            return True
        return self._is_missing(rule)

    def _is_missing(self, rule: str) -> bool:
        """``netsh`` also fails to delete a rule that does not exist: nothing to undo then.

        Only if the firewall answers something else; with its service stopped all fails.
        """
        return self._answers("show", "currentprofile") and not self._answers(
            "firewall", "show", "rule", rule
        )

    @staticmethod
    def _answers(*arguments: str) -> bool:
        try:
            shown = subprocess.run(
                ["netsh", "advfirewall", *arguments],
                check=False,
                shell=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return shown.returncode == 0
