"""Common contract for firewall adapters."""

from abc import ABC, abstractmethod


class FirewallAdapter(ABC):
    """Interface to block and unblock IP addresses."""

    @abstractmethod
    def block_ip(self, ip: str) -> bool:
        """Blocks an IP and returns whether the operation succeeded."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> bool:
        """Unblocks an IP and returns whether the operation succeeded."""

    def undo_refused_block(self, ip: str) -> bool:
        """Removes what a block that failed may have left; returns whether nothing is left."""
        return self.unblock_ip(ip)
