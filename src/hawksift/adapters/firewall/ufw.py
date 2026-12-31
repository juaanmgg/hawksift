"""Safe adapter for UFW on Linux."""

import ipaddress
import logging
import subprocess

from hawksift.adapters.firewall.base import FirewallAdapter

LOGGER = logging.getLogger(__name__)


class UfwAdapter(FirewallAdapter):
    """Runs UFW rules without going through a shell."""

    @staticmethod
    def _run(command: list[str]) -> bool:
        # Without a time limit: ufw empties its chains before it fills them again, and killing
        # it in between would leave the server without its own rules.
        try:
            subprocess.run(
                command,
                check=True,
                shell=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            LOGGER.exception("Could not run the UFW command")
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
        # ``prepend`` puts the rule ahead of any existing ``allow`` (e.g.
        # ``allow 22/tcp``), which would otherwise override it. It works with IPv4 and
        # IPv6, unlike ``insert 1``, which fails with IPv6 if IPv4 rules come first.
        return self._run(["ufw", "prepend", "deny", "from", ip, "to", "any"])

    def unblock_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        # ``ufw delete`` finds the rule by its specification, not its position, so it
        # removes the same rule created with ``prepend``.
        return self._run(["ufw", "delete", "deny", "from", ip, "to", "any"])

    def undo_refused_block(self, ip: str) -> bool:
        # Not for a block that worked: with IPv6 off ufw does not list the IPv6 rules it
        # keeps, and they come back when it is on again.
        return self.unblock_ip(ip) or (self._valid_ip(ip) and self._is_missing(ip))

    @staticmethod
    def _is_missing(ip: str) -> bool:
        """With IPv6 off, ufw refuses to delete an IPv6 rule, but it does not have it either."""
        try:
            added = subprocess.run(
                ["ufw", "show", "added"],
                check=True,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
            ).stdout
        except FileNotFoundError:
            return True  # without ufw there are no rules
        except (OSError, subprocess.SubprocessError):
            return False  # it cannot be known, so it has to be tried again
        address = ipaddress.ip_address(ip)
        return not any(address in _addresses(line) for line in added.splitlines())


def _addresses(rule: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    found = []
    for word in rule.split():
        try:
            found.append(ipaddress.ip_address(word))
        except ValueError:
            continue
    return found
